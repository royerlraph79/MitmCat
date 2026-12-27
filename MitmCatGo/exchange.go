package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"
)

func millis(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000
}

func dialPhase(err error) string {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "dns"
	}
	return "connect"
}

// exchangeTrace collects per-phase times. Dialing may race several addresses
// and may even finish after another connection served the request.
type exchangeTrace struct {
	mu                        sync.Mutex
	start                     time.Time
	dnsStart, dnsDone         time.Time
	connectStart, connectDone time.Time
	tlsStart, tlsDone         time.Time
	gotConn, wrote, firstByte time.Time
	reused                    bool
	addr                      string
	tlsErr                    error
}

func (t *exchangeTrace) set(field *time.Time, overwrite bool) {
	t.mu.Lock()
	if overwrite || field.IsZero() {
		*field = time.Now()
	}
	t.mu.Unlock()
}

func (t *exchangeTrace) hooks() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart:     func(httptrace.DNSStartInfo) { t.set(&t.dnsStart, false) },
		DNSDone:      func(httptrace.DNSDoneInfo) { t.set(&t.dnsDone, true) },
		ConnectStart: func(string, string) { t.set(&t.connectStart, false) },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				t.set(&t.connectDone, false)
			}
		},
		TLSHandshakeStart: func() { t.set(&t.tlsStart, false) },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			t.set(&t.tlsDone, true)
			t.mu.Lock()
			t.tlsErr = err
			t.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			t.mu.Lock()
			t.gotConn = time.Now()
			t.reused = info.Reused
			if info.Conn != nil {
				t.addr = info.Conn.RemoteAddr().String()
			}
			t.mu.Unlock()
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { t.set(&t.wrote, true) },
		GotFirstResponseByte: func() { t.set(&t.firstByte, true) },
	}
}

func (t *exchangeTrace) timings(end time.Time) *Timings {
	t.mu.Lock()
	defer t.mu.Unlock()
	span := func(from, to time.Time) float64 {
		if from.IsZero() || to.IsZero() || to.Before(from) {
			return -1
		}
		return millis(to.Sub(from))
	}
	out := &Timings{Blocked: -1, DNS: -1, Connect: -1, SSL: -1}
	if !t.reused {
		out.DNS = span(t.dnsStart, t.dnsDone)
		out.SSL = span(t.tlsStart, t.tlsDone)
		out.Connect = span(t.connectStart, t.connectDone)
		if out.SSL >= 0 && out.Connect >= 0 {
			out.Connect += out.SSL
		}
	}
	gotConn := t.gotConn
	if gotConn.IsZero() {
		gotConn = end
	}
	out.Blocked = max(0, millis(gotConn.Sub(t.start))-max(0, out.DNS)-max(0, out.Connect))
	if t.gotConn.IsZero() {
		return out // send, wait and receive are mandatory in HAR: they stay 0
	}
	wrote := t.wrote
	if wrote.IsZero() || (!t.firstByte.IsZero() && wrote.After(t.firstByte)) {
		wrote = t.firstByte // answered before the upload finished
	}
	if wrote.IsZero() {
		wrote = end
	}
	firstByte := t.firstByte
	if firstByte.IsZero() {
		firstByte = end
	}
	out.Send = max(0, span(t.gotConn, wrote))
	out.Wait = max(0, span(wrote, firstByte))
	out.Receive = max(0, span(firstByte, end))
	return out
}

func (t *exchangeTrace) errorPhase(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "client-closed"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case !t.gotConn.IsZero() && t.wrote.IsZero():
		return "request"
	case !t.gotConn.IsZero():
		return "response"
	case t.tlsErr != nil || (!t.tlsStart.IsZero() && t.tlsDone.IsZero()):
		return "tls"
	default:
		return dialPhase(err)
	}
}

func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, f := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(f), token) {
				return true
			}
		}
	}
	return false
}

func statusText(resp *http.Response) string {
	return strings.TrimSpace(strings.TrimPrefix(resp.Status, strconv.Itoa(resp.StatusCode)))
}

func copyWithFlush(w http.ResponseWriter, record io.Writer, src io.Reader) (total int64, readErr, writeErr error) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 16*1024)
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			_, _ = record.Write(buf[:nr])
			nw, werr := w.Write(buf[:nr])
			total += int64(nw)
			if werr == nil && nw != nr {
				werr = io.ErrShortWrite
			}
			if werr != nil {
				return total, nil, werr
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				rerr = nil
			}
			return total, rerr, nil
		}
	}
}

func (p *proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Scheme == "" && isLoopbackHost(r.Host) && strings.HasPrefix(r.URL.Path, "/__mitmcat__/") {
		p.handleControlRequest(w, r)
		return
	}
	start := time.Now()
	host := normalizeHost(hostOnly(r.Host))
	if host == "" {
		host = normalizeHost(hostOnly(r.URL.Host))
	}
	scheme := r.URL.Scheme
	if scheme == "" {
		// Non-CONNECT HTTP proxy requests always carry an absolute http:// URL;
		// origin-form requests arrive over MITM TLS connections.
		scheme = "https"
	}
	if host == "" {
		http.Error(w, "mitmcat: missing host", http.StatusBadGateway)
		return
	}

	outURL := *r.URL
	outURL.Scheme = scheme
	outURL.Host = r.Host
	if outURL.Host == "" {
		outURL.Host = host
	}

	trace := &exchangeTrace{start: start}
	c := Capture{
		StartedAt:         start.UTC().Format(time.RFC3339Nano),
		Method:            r.Method,
		Scheme:            scheme,
		Host:              host,
		Path:              r.URL.RequestURI(),
		URL:               outURL.String(),
		ClientHTTPVersion: r.Proto,
		ReqHeaders:        cloneHeader(r.Header),
	}
	if mc, ok := r.Context().Value(mitmConnKey{}).(*mitmTrackConn); ok {
		info := mc.info
		c.TLS = &info
	}
	var reqBody, respBody *bodyRecorder
	finish := func() int64 {
		end := time.Now()
		c.Time = end.UTC().Format(time.RFC3339Nano)
		c.DurationMS = end.Sub(start).Milliseconds()
		c.Timings = trace.timings(end)
		trace.mu.Lock()
		c.ServerAddress, c.ConnectionReused = trace.addr, trace.reused
		trace.mu.Unlock()
		c.ReqSize, c.RespSize = reqBody.size(), respBody.size()
		c.ReqPreview, c.RespPreview = reqBody.previewText(), respBody.previewText()
		return captures.addWithBodies(c, reqBody, respBody)
	}

	const maxBufferedReqBody = 1 << 20 // 1 MiB: safe to buffer for retries, stream larger/chunked bodies.
	var outBody io.Reader
	var outContentLength int64
	if r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		defer r.Body.Close()
		reqBody = newBodyRecorder()
		if r.ContentLength > 0 && r.ContentLength <= maxBufferedReqBody {
			buf, readErr := io.ReadAll(io.LimitReader(r.Body, maxBufferedReqBody+1))
			_, _ = reqBody.Write(buf)
			if readErr != nil {
				logf("read request body %s %s%s: %v", r.Method, host, r.URL.RequestURI(), readErr)
				c.Error, c.ErrorPhase = readErr.Error(), "client-request"
				finish()
				http.Error(w, "mitmcat: read request body: "+readErr.Error(), http.StatusBadRequest)
				return
			}
			outBody = bytes.NewReader(buf)
			outContentLength = int64(len(buf))
		} else {
			outBody = io.TeeReader(r.Body, reqBody)
			outContentLength = r.ContentLength // -1 when chunked
		}
	}

	ctx := httptrace.WithClientTrace(r.Context(), trace.hooks())
	outReq, err := http.NewRequestWithContext(ctx, r.Method, outURL.String(), outBody)
	if err != nil {
		logf("build request %s %s%s: %v", r.Method, host, r.URL.RequestURI(), err)
		c.Error, c.ErrorPhase = err.Error(), "client-request"
		finish()
		http.Error(w, "mitmcat: invalid request: "+err.Error(), http.StatusBadRequest)
		return
	}
	upgrade := ""
	if headerHasToken(r.Header, "Connection", "upgrade") {
		upgrade = r.Header.Get("Upgrade")
	}
	outReq.URL = &outURL
	outReq.Host = outURL.Host
	copyHeader(outReq.Header, r.Header)
	removeHopHeaders(outReq.Header)
	if headerHasToken(r.Header, "Te", "trailers") {
		outReq.Header.Set("Te", "trailers") // gRPC servers insist on it
	}
	if _, ok := outReq.Header["User-Agent"]; !ok {
		outReq.Header.Set("User-Agent", "") // keep Go from adding its own
	}
	// Let net/http manage Content-Length and Expect cleanly to avoid stalls on POST.
	outReq.Header.Del("Content-Length")
	outReq.Header.Del("Expect")
	outReq.ContentLength = outContentLength

	transport := p.transport
	// h2c is the one upgrade that must not pass: what follows is not HTTP/1.1.
	if upgrade != "" && !strings.EqualFold(upgrade, "h2c") {
		transport = p.upgradeTransport
		outReq.Header.Set("Connection", "Upgrade")
		outReq.Header.Set("Upgrade", upgrade)
		// Without permessage-deflate, frames can be recorded as they are.
		outReq.Header.Del("Sec-Websocket-Extensions")
	} else {
		outReq.Header.Del("Http2-Settings")
		// Advertise only gzip so the server does not reply with "ttzip" (zstd
		// with a private dictionary we cannot read) or brotli. The reply is
		// gunzipped below, leaving the capture and the app with readable bodies.
		outReq.Header.Set("Accept-Encoding", "gzip")
		outReq.Header.Del("Ttzip-Tlb")
	}

	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		logf("upstream %s %s%s: %v", r.Method, host, r.URL.RequestURI(), err)
		c.Status = http.StatusBadGateway
		c.Error, c.ErrorPhase = err.Error(), trace.errorPhase(r.Context(), err)
		finish()
		http.Error(w, "mitmcat: upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	c.Status = resp.StatusCode
	c.StatusText = statusText(resp)
	c.HTTPVersion = resp.Proto
	c.RespHeaders = cloneHeader(resp.Header)
	if resp.TLS != nil {
		if c.TLS == nil {
			c.TLS = &TLSInfo{}
		}
		c.TLS.ServerVersion = tls.VersionName(resp.TLS.Version)
		c.TLS.ServerCipher = tls.CipherSuiteName(resp.TLS.CipherSuite)
		c.TLS.ServerALPN = resp.TLS.NegotiatedProtocol
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		p.serveUpgrade(w, resp, upgrade, finish)
		return
	}

	copyHeader(w.Header(), resp.Header)
	removeHopHeaders(w.Header())
	// HTTP/3 would bypass the proxy.
	w.Header().Del("Alt-Svc")
	bodyAllowed := bodyAllowedForStatus(resp.StatusCode, r.Method)
	// Transparently gunzip the reply. We advertised only gzip upstream, so this
	// is the single encoding we expect; the app and the capture then both see
	// plaintext. A body we cannot start decoding is relayed untouched.
	bodyReader := io.Reader(resp.Body)
	decoded := false
	if bodyAllowed && strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		if zr, zerr := gzip.NewReader(resp.Body); zerr == nil {
			bodyReader = zr
			decoded = true
			defer zr.Close()
		} else {
			logf("gzip reader %s %s%s: %v", r.Method, host, r.URL.RequestURI(), zerr)
		}
	}
	if decoded {
		// The body is now identity: drop the stale framing from both the reply
		// and the recorded headers, and note the encoding it arrived in.
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
		delete(c.RespHeaders, "Content-Encoding")
		delete(c.RespHeaders, "Content-Length")
		c.RespHeaders["X-Mitmcat-Decoded-From"] = []string{"gzip"}
	} else if bodyAllowed && resp.ContentLength >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	} else if !bodyAllowed && r.Method != http.MethodHead && resp.StatusCode != http.StatusNotModified {
		// HEAD and 304 describe the body they leave out; keep their length.
		w.Header().Del("Content-Length")
	}
	// Announcing trailers makes net/http use chunked encoding, which they need.
	announced := make(map[string]bool, len(resp.Trailer))
	for name := range resp.Trailer {
		w.Header().Add("Trailer", name)
		announced[name] = true
	}
	w.WriteHeader(resp.StatusCode)

	var readErr, writeErr error
	if bodyAllowed {
		respBody = newBodyRecorder()
		_, readErr, writeErr = copyWithFlush(w, respBody, bodyReader)
	}
	if len(resp.Trailer) > 0 {
		c.RespTrailers = cloneHeader(resp.Trailer)
		for name, values := range resp.Trailer {
			if !announced[name] {
				name = http.TrailerPrefix + name
			}
			for _, v := range values {
				w.Header().Add(name, v)
			}
		}
	}
	if copyErr := errors.Join(readErr, writeErr); copyErr != nil {
		c.Error, c.ErrorPhase = copyErr.Error(), "response-body"
		if writeErr != nil || r.Context().Err() != nil {
			c.ErrorPhase = "client-closed"
		}
		logf("body copy %s %s%s: %v", r.Method, host, r.URL.RequestURI(), copyErr)
	}
	finish()
	logf("%s %s %s%s -> %d (%dms, req=%dB, resp=%dB)",
		r.Method, scheme, host, r.URL.RequestURI(), resp.StatusCode, c.DurationMS, c.ReqSize, c.RespSize)
	if readErr != nil {
		// Break the connection so the client sees a truncated body as an
		// error and not as a complete response.
		panic(http.ErrAbortHandler)
	}
}
