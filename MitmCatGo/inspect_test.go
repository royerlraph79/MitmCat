package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// newTestProxy runs a proxy whose upstream connections all go to origin.
func newTestProxy(t *testing.T, origin *httptest.Server) (*proxy, string) {
	t.Helper()
	setDataDir("")
	if err := captures.setDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	p, err := newProxy()
	if err != nil {
		t.Fatal(err)
	}
	if origin != nil {
		pool := x509.NewCertPool()
		pool.AddCert(origin.Certificate())
		addr := origin.Listener.Addr().String()
		for _, tr := range []*http.Transport{p.transport, p.upgradeTransport} {
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			tr.TLSClientConfig.RootCAs = pool
		}
		p.chains.entries["example.com:443"] = chainEntry{chain: [][]byte{origin.Certificate().Raw}, fetched: time.Now()}
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.chanL.addr = ln.Addr()
	go p.serve(ln)
	t.Cleanup(func() {
		_ = ln.Close()
		_ = p.chanL.Close()
		_ = p.httpSrv.Close()
		p.closeRaw()
		_ = captures.setDir("")
	})
	return p, ln.Addr().String()
}

func clientFor(p *proxy, addr, userAgent string) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(p.ca.cert)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy:              http.ProxyURL(&url.URL{Scheme: "http", Host: addr}),
		ProxyConnectHeader: http.Header{"User-Agent": {userAgent}},
		TLSClientConfig:    &tls.Config{RootCAs: pool},
		DisableCompression: true,
	}}
}

func waitCaptures(t *testing.T, n int) []Capture {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		got := captures.snapshot()
		if len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("want %d captures, have %d: %+v", n, len(got), got)
		}
	}
}

func readBody(t *testing.T, id int64, part string) string {
	t.Helper()
	var out []byte
	for {
		chunk, err := captures.bodyChunk(id, part, int64(len(out)))
		if err != nil {
			t.Fatalf("body %d.%s: %v", id, part, err)
		}
		if len(chunk) == 0 {
			return string(out)
		}
		out = append(out, chunk...)
	}
}

const cronetUA = "TikTok 48.3.0 rv:483000 (iPhone; iOS 26.7.3; en_US) Cronet Mobile/15E148"

func TestCronetGetsCASignedLeafAndFullCapture(t *testing.T) {
	big := strings.Repeat("0123456789", 60_000) // far beyond the preview and one chunk
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	_, _ = io.WriteString(zw, big)
	_ = zw.Close()

	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept-Encoding"); got != "gzip" {
			t.Errorf("Accept-Encoding = %q", got)
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Alt-Svc", `h3=":443"`)
		_, _ = w.Write(zipped.Bytes())
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()

	p, addr := newTestProxy(t, origin)
	client := clientFor(p, addr, cronetUA)
	for range 2 {
		req, _ := http.NewRequest("POST", "https://example.com/aweme/v1/feed/?a=1", strings.NewReader("request-body"))
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != big {
			t.Fatalf("response body was not gunzipped in transit: %d bytes", len(body))
		}
		if resp.Header.Get("Content-Encoding") != "" {
			t.Fatal("Content-Encoding must be stripped once the body is decoded")
		}
		if resp.Header.Get("Alt-Svc") != "" {
			t.Fatal("Alt-Svc must not reach the client")
		}
	}

	all := waitCaptures(t, 2)
	c, first := all[0], all[1]
	if c.TLS == nil || c.TLS.Certificate != "local-ca" || c.TLS.SNI != "example.com" || c.TLS.ServerVersion == "" {
		t.Fatalf("TLS info: %+v", c.TLS)
	}
	if c.HTTPVersion != "HTTP/2.0" || c.URL != "https://example.com/aweme/v1/feed/?a=1" {
		t.Fatalf("version %q url %q", c.HTTPVersion, c.URL)
	}
	if c.RespHeaders["Alt-Svc"] == nil {
		t.Fatal("the capture must keep the original headers")
	}
	if c.RespHeaders["Content-Encoding"] != nil {
		t.Fatal("a decoded capture must drop the stale Content-Encoding")
	}
	if got := c.RespHeaders["X-Mitmcat-Decoded-From"]; len(got) != 1 || got[0] != "gzip" {
		t.Fatalf("decoded-from annotation = %v", got)
	}
	if got := readBody(t, c.ID, "req"); got != "request-body" {
		t.Fatalf("request body %q", got)
	}
	if got := readBody(t, c.ID, "resp"); got != big {
		t.Fatalf("response body: %d bytes, want %d", len(got), len(big))
	}
	if first.Timings.Connect < 0 || first.Timings.SSL < 0 || first.ConnectionReused {
		t.Fatalf("first request timings: %+v", first.Timings)
	}
	if c.Timings.Connect != -1 || c.Timings.SSL != -1 || !c.ConnectionReused {
		t.Fatalf("reused connection timings: %+v", c.Timings)
	}
}

func TestMalformedLeafFallsBackToCAPerClient(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	p, addr := newTestProxy(t, origin)

	// Go parses the leaf itself, just like a bundled BoringSSL would.
	client := clientFor(p, addr, "OwnTLS/1.0")
	if _, err := client.Get("https://example.com/"); err == nil {
		t.Fatal("the malformed leaf should have been refused")
	}
	first := waitCaptures(t, 1)[0]
	if first.Method != "TLS" || (first.TLS.Alert != "decode_error" && first.TLS.Alert != "bad_certificate") || first.ErrorPhase != "client-tls" {
		t.Fatalf("rejection capture: %+v %+v", first, first.TLS)
	}
	resp, err := client.Get("https://example.com/")
	if err != nil {
		t.Fatalf("second attempt should get the CA leaf: %v", err)
	}
	resp.Body.Close()

	if mode, bypass, _ := p.policy.decide("Safari", "example.com"); mode != leafMalformed || bypass {
		t.Fatal("another app on the same host must be unaffected")
	}
}

func TestUntrustedCAEndsInPassthrough(t *testing.T) {
	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	p, addr := newTestProxy(t, origin)
	client := clientFor(p, addr, cronetUA)
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs = x509.NewCertPool()
	if _, err := client.Get("https://example.com/"); err == nil {
		t.Fatal("expected a trust failure")
	}
	c := waitCaptures(t, 1)[0]
	if c.Path != "(auto-passthrough)" || !strings.Contains(c.Note, "companion dylib") {
		t.Fatalf("capture: %+v", c)
	}
	if _, bypass, reason := p.policy.decide(cronetUA, "example.com"); !bypass || reason == "" {
		t.Fatal("host should be bypassed for this client")
	}
}

func TestPolicyStrikes(t *testing.T) {
	p := newTLSPolicy()
	now := time.Now()
	p.now = func() time.Time { return now }
	fail := func(ua string, mode leafMode, class failureClass) policyAction {
		return p.failure(ua, "h", mode, class, "why")
	}

	// Once it worked, only repeated failures count.
	p.success("app", "h", leafMalformed)
	if fail("app", leafMalformed, failureCertificate) != actionNone ||
		fail("app", leafMalformed, failureCertificate) != actionNone {
		t.Fatal("reacted before the third strike")
	}
	if fail("app", leafMalformed, failureCertificate) != actionUseCA {
		t.Fatal("third strike should switch certificates")
	}
	// A straggler from before the switch is not evidence about the new leaf.
	if fail("app", leafMalformed, failureCertificate) != actionNone {
		t.Fatal("straggler counted")
	}
	if fail("app", leafCA, failureCertificate) != actionBypass {
		t.Fatal("expected bypass")
	}
	if _, bypass, _ := p.decide("app", "h"); !bypass {
		t.Fatal("not bypassed")
	}
	now = now.Add(bypassDuration + time.Second)
	if _, bypass, _ := p.decide("app", "h"); bypass {
		t.Fatal("bypass must expire")
	}

	// An abandoned connection or a timeout proves nothing on its own.
	if fail("pre", leafMalformed, failureAbrupt) != actionNone || fail("pre", leafMalformed, failureOther) != actionNone {
		t.Fatal("reacted to weak evidence")
	}
	now = now.Add(strikeWindow + time.Second)
	if fail("pre", leafMalformed, failureAbrupt) != actionNone {
		t.Fatal("strikes must expire")
	}
}

func TestClassifyHandshakeError(t *testing.T) {
	// The exact error reported for TikTok, produced by a real alert 46.
	a, b := net.Pipe()
	go func() {
		buf := make([]byte, 4096)
		_, _ = b.Read(buf)
		_, _ = b.Write([]byte{21, 3, 3, 0, 2, 2, 46})
	}()
	err := tls.Client(a, &tls.Config{InsecureSkipVerify: true}).Handshake()
	if err == nil || err.Error() != "remote error: tls: unknown certificate" {
		t.Fatalf("err = %v", err)
	}
	if class, alert := classifyHandshakeError(err); class != failureCertificate || alert != 46 {
		t.Fatalf("got %v, %d", class, alert)
	}
	for err, want := range map[error]failureClass{
		io.EOF:                 failureAbrupt,
		os.ErrDeadlineExceeded: failureOther,
		errors.New("tls: client offered only unsupported versions"): failureProtocol,
		errors.New("something local"):                               failureOther,
	} {
		if got, _ := classifyHandshakeError(err); got != want {
			t.Errorf("%v: got %v, want %v", err, got, want)
		}
	}
}

func TestCAPersistsAndLeafCopiesNames(t *testing.T) {
	dir := t.TempDir()
	a, err := loadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadOrCreateCA(dir)
	if err != nil || !a.cert.Equal(b.cert) {
		t.Fatalf("CA changed across restarts (%v)", err)
	}
	if st, _ := os.Stat(filepath.Join(dir, caFileName)); st.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode %v", st.Mode())
	}
	genuine, err := a.issue("*.tiktokv.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := b.leafFor("api.tiktokv.com", genuine.Certificate[:1])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	for _, name := range []string{"api.tiktokv.com", "log.tiktokv.com"} {
		if _, err := leaf.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, caFileName), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := loadOrCreateCA(dir); err != nil || c.cert.Equal(a.cert) {
		t.Fatalf("damaged CA file was not replaced (%v)", err)
	}
}

func TestSpoolPagingAndEviction(t *testing.T) {
	s := newCaptureStore(250)
	dir := t.TempDir()
	if err := s.setDir(dir); err != nil {
		t.Fatal(err)
	}
	for range 260 {
		s.add(Capture{Method: "GET"})
	}
	var ids []int64
	for last := int64(0); ; {
		page := s.page(last, 100, 0)
		if len(page) == 0 {
			break
		}
		if len(page) > 100 || page[0].ID < page[len(page)-1].ID {
			t.Fatal("pages must be bounded and newest first")
		}
		last = page[0].ID
		for i := len(page) - 1; i >= 0; i-- {
			ids = append(ids, page[i].ID)
		}
	}
	if len(ids) != 250 || ids[0] != 11 || ids[249] != 260 {
		t.Fatalf("got %d ids, %d..%d", len(ids), ids[0], ids[len(ids)-1])
	}
	if files, _ := os.ReadDir(dir); len(files) != 250 {
		t.Fatalf("%d files left", len(files))
	}

	// Over the size limit the oldest bodies go, their metadata stays.
	s.maxBytes = 15
	var last int64
	for range 2 {
		b := &bodyRecorder{dir: dir}
		_, _ = b.Write([]byte("0123456789"))
		last = s.addWithBodies(Capture{}, nil, b)
	}
	if _, err := s.bodyChunk(last-1, "resp", 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old body still there: %v", err)
	}
	if got, err := s.bodyChunk(last, "resp", 4); err != nil || string(got) != "456789" {
		t.Fatalf("%q %v", got, err)
	}

	// A new process continues the numbering the app relies on.
	next := newCaptureStore(10)
	if err := next.setDir(dir); err != nil {
		t.Fatal(err)
	}
	if id := next.add(Capture{}); id != last+1 {
		t.Fatalf("id %d after restart, want %d", id, last+1)
	}
}

func TestLargeBodyIsTruncatedInCaptureOnly(t *testing.T) {
	s := newCaptureStore(10)
	dir := t.TempDir()
	_ = s.setDir(dir)
	b := &bodyRecorder{dir: dir}
	chunk := make([]byte, 1<<20)
	for range 9 {
		if n, err := b.Write(chunk); n != len(chunk) || err != nil {
			t.Fatal(n, err)
		}
	}
	s.addWithBodies(Capture{}, nil, b)
	info := s.snapshot()[0].RespBody
	if !info.Truncated || info.Captured != maxStoredBody || b.size() != 9<<20 {
		t.Fatalf("%+v", info)
	}
}

func TestUpstreamErrorsAreClassified(t *testing.T) {
	p, addr := newTestProxy(t, nil)
	closed, _ := net.Listen("tcp4", "127.0.0.1:0")
	target := closed.Addr().String()
	closed.Close()
	client := clientFor(p, addr, "x")
	for _, tc := range []struct{ url, phase string }{
		{"http://" + target + "/", "connect"},
		{"http://does-not-exist.invalid/", "dns"},
	} {
		resp, err := client.Get(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		c := captures.snapshot()[0]
		if resp.StatusCode != 502 || c.ErrorPhase != tc.phase || c.Error == "" {
			t.Errorf("%s: %d %q %q", tc.url, resp.StatusCode, c.ErrorPhase, c.Error)
		}
	}
}

func TestTrailersAndTruncatedUpstream(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cut" {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Trailer", "Grpc-Status")
		_, _ = io.WriteString(w, "data")
		w.Header().Set("Grpc-Status", "0")
		w.Header().Set(http.TrailerPrefix+"Late", "yes")
	}))
	defer origin.Close()
	p, addr := newTestProxy(t, origin)
	client := clientFor(p, addr, cronetUA)

	resp, err := client.Get("https://example.com/grpc")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Trailer.Get("Grpc-Status") != "0" || resp.Trailer.Get("Late") != "yes" {
		t.Fatalf("trailers: %v", resp.Trailer)
	}
	if c := waitCaptures(t, 1)[0]; c.RespTrailers["Grpc-Status"] == nil {
		t.Fatalf("trailers not captured: %+v", c)
	}

	resp, err = client.Get("https://example.com/cut")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadAll(resp.Body); err == nil {
		t.Fatal("client must notice the truncation")
	}
	resp.Body.Close()
	if c := waitCaptures(t, 2)[0]; c.ErrorPhase != "response-body" || readBody(t, c.ID, "resp") != "partial" {
		t.Fatalf("capture: %+v", c)
	}
}

func TestWebSocketIsRelayedAndRecorded(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-WebSocket-Extensions") != "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			t.Errorf("upstream headers: %v", r.Header)
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		frame := make([]byte, 11)
		_, _ = io.ReadFull(rw, frame)
		// "wor" + "ld" in two fragments with a ping in between, then binary.
		_, _ = conn.Write([]byte("\x01\x03wor\x89\x01!\x80\x02ld\x82\x02\x00\xff"))
	}))
	origin.EnableHTTP2 = true // upgrades must still go out over HTTP/1.1
	origin.StartTLS()
	defer origin.Close()
	p, addr := newTestProxy(t, origin)

	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = io.WriteString(raw, "CONNECT example.com:443 HTTP/1.1\r\nUser-Agent: "+cronetUA+"\r\n\r\n")
	if line, _ := bufio.NewReaderSize(raw, 16).ReadString('\n'); !strings.Contains(line, "200") {
		t.Fatal(line)
	}
	// The rest of the CONNECT reply may still be unread; drop it.
	_ = raw.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = io.Copy(io.Discard, raw)
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	pool := x509.NewCertPool()
	pool.AddCert(p.ca.cert)
	conn := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "example.com"})
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n"+
		"\x81\x85\x01\x02\x03\x04"+string([]byte{'h' ^ 1, 'e' ^ 2, 'l' ^ 3, 'l' ^ 4, 'o' ^ 1}))
	reply, _ := io.ReadAll(conn)
	if !bytes.HasPrefix(reply, []byte("HTTP/1.1 101 ")) || !bytes.HasSuffix(reply, []byte("\x82\x02\x00\xff")) {
		t.Fatalf("reply %q", reply)
	}

	c := waitCaptures(t, 1)[0]
	if c.Status != 101 {
		t.Fatalf("%+v", c)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(readBody(t, c.ID, "ws")), "\n") {
		var m wsMessage
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m.Type+":"+m.Data)
	}
	b64 := base64.StdEncoding.EncodeToString
	want := map[string]bool{"send:hello": true, "receive:" + b64([]byte("!")): true, "receive:world": true, "receive:" + b64([]byte{0, 0xff}): true}
	if len(got) != len(want) {
		t.Fatalf("messages %q", got)
	}
	for _, m := range got {
		if !want[m] {
			t.Fatalf("messages %q", got)
		}
	}
}

func TestTunnelKeepsReplyAfterHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		body, _ := io.ReadAll(c) // answers only once the client finished sending
		_, _ = c.Write(bytes.ToUpper(body))
	}()
	_, addr := newTestProxy(t, nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "CONNECT "+ln.Addr().String()+" HTTP/1.1\r\n\r\nhello")
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, err := io.ReadAll(c)
	if err != nil || !bytes.HasSuffix(reply, []byte("\r\n\r\nHELLO")) {
		t.Fatalf("%q %v", reply, err)
	}
}

func TestPublicCAEndpointNeedsNoToken(t *testing.T) {
	p, addr := newTestProxy(t, nil)
	setControlToken("0123456789abcdef0123456789abcdef")
	defer setControlToken("")
	resp, err := http.Get("http://" + addr + "/__mitmcat__/ca.der")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	der, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(der, p.ca.cert.Raw) {
		t.Fatal("wrong CA")
	}
	resp, err = http.Get("http://" + addr + "/__mitmcat__/body?id=1&part=resp")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bodies must need the token, got %d", resp.StatusCode)
	}
}
