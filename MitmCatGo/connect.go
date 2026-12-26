package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

type mitmConnKey struct{}

// mitmTrackConn is an intercepted, decrypted client connection.
type mitmTrackConn struct {
	net.Conn
	proxy       *proxy
	host        string
	userAgent   string
	mode        leafMode
	info        TLSInfo
	handshakeAt time.Time
	seenFirst   bool
}

// Read watches the first read: that is where a client which finished the
// handshake and only then checked the certificate reveals its verdict.
func (c *mitmTrackConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.seenFirst {
		c.seenFirst = true
		if n > 0 {
			c.proxy.policy.success(c.userAgent, c.host, c.mode)
		} else if err != nil && (remoteAlert(err) > 0 ||
			(errors.Is(err, syscall.ECONNRESET) && time.Since(c.handshakeAt) < 2*time.Second)) {
			c.proxy.handshakeFailed(c.host, c.userAgent, c.mode, c.info, c.handshakeAt, err)
		}
	}
	return n, err
}

func newEvent(method, host, port, path string, start time.Time) Capture {
	return Capture{
		StartedAt:  start.UTC().Format(time.RFC3339Nano),
		Method:     method,
		Scheme:     "https",
		Host:       host,
		Path:       path,
		URL:        "https://" + net.JoinHostPort(host, port),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func (p *proxy) handshakeFailed(host, userAgent string, mode leafMode, info TLSInfo, start time.Time, err error) {
	class, alert := classifyHandshakeError(err)
	if alert == 50 && mode == leafMalformed {
		class = failureCertificate // decode_error: the leaf itself did not parse
	}
	reason := class.String()
	if name, ok := alertNames[alert]; ok {
		info.Alert = name
		reason += " (" + name + ")"
	}
	action := p.policy.failure(userAgent, host, mode, class, reason)
	logf("TLS handshake failed (%s, %s, sni=%q, client=%q): %v [%s]", host, mode, info.SNI, userAgent, err, class)
	if action == actionNone {
		return
	}
	c := newEvent("TLS", host, "443", "(certificate rejected)", start)
	c.TLS = &info
	c.ErrorPhase = "client-tls"
	c.Error = err.Error()
	if userAgent != "" {
		c.ReqHeaders = map[string][]string{"User-Agent": {userAgent}}
	}
	if action == actionUseCA {
		c.Note = "This client checks certificates itself. Retrying with a certificate signed by the MitmCat CA."
	} else {
		c.Path = "(auto-passthrough)"
		c.Error += " (switched host to passthrough)"
		if class == failureCertificate {
			c.Note = "The client does not trust the MitmCat CA. Apps with their own TLS library need the companion dylib; others need the CA installed and trusted."
		} else {
			c.Note = "The client and MitmCat could not agree on a TLS connection."
		}
	}
	captures.add(c)
}

func (p *proxy) handleConnect(conn net.Conn, br *bufio.Reader, host, port, userAgent string) {
	if port != "443" {
		p.tunnel(conn, br, host, port, "Only port 443 is intercepted")
		return
	}
	mode, bypass, reason := p.policy.decide(userAgent, host)
	if bypass {
		p.tunnel(conn, br, host, port, "Passthrough: "+reason)
		return
	}
	if mode == leafMalformed {
		// This leaf is only useful together with the genuine chain.
		if _, err := p.chains.get(host, port); err != nil {
			logf("chain fetch failed for %s:%s: %v (falling back to tunnel)", host, port, err)
			p.tunnel(conn, br, host, port, "Passthrough: cannot fetch the server certificate: "+err.Error())
			return
		}
	}
	raw, err := acceptConnect(conn, br)
	if err != nil {
		_ = conn.Close()
		return
	}
	p.mitmConn(raw, host, port, userAgent, mode)
}

// acceptConnect answers the CONNECT and returns a connection that first replays
// whatever the client already sent behind it.
func acceptConnect(conn net.Conn, br *bufio.Reader) (net.Conn, error) {
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() == 0 {
		return conn, nil
	}
	prefix := make([]byte, br.Buffered())
	if _, err := io.ReadFull(br, prefix); err != nil {
		return nil, err
	}
	return &prefixConn{Conn: conn, prefix: prefix}, nil
}

func (p *proxy) mitmConn(raw net.Conn, connectHost, connectPort, userAgent string, mode leafMode) {
	start := time.Now()
	info := TLSInfo{Certificate: mode.String()}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// The client side stays on HTTP/1.1 to fit the extension's memory
		// limit; the upstream side negotiates HTTP/2 independently.
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			info.SNI = hello.ServerName
			info.ClientALPN = append([]string(nil), hello.SupportedProtos...)
			host := normalizeHost(hello.ServerName)
			if host == "" {
				host = connectHost
			}
			if mode == leafCA {
				return p.ca.leafFor(host, p.chains.peek(host, connectPort))
			}
			chain, err := p.chains.get(host, connectPort)
			if err != nil {
				return nil, err
			}
			certs := make([][]byte, 0, 1+len(chain))
			certs = append(certs, p.attacker.Certificate[0])
			certs = append(certs, chain...)
			return &tls.Certificate{Certificate: certs, PrivateKey: p.attacker.PrivateKey}, nil
		},
	}
	tlsConn := tls.Server(raw, cfg)
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		p.handshakeFailed(connectHost, userAgent, mode, info, start, err)
		_ = raw.Close()
		return
	}
	_ = raw.SetDeadline(time.Time{})
	state := tlsConn.ConnectionState()
	info.ClientVersion = tls.VersionName(state.Version)
	info.ClientCipher = tls.CipherSuiteName(state.CipherSuite)
	logf("%s TLS ok (%s): %s / %s / alpn=%q", connectHost, mode, info.ClientVersion, info.ClientCipher, state.NegotiatedProtocol)
	select {
	case p.chanL.conns <- &mitmTrackConn{
		Conn:        tlsConn,
		proxy:       p,
		host:        connectHost,
		userAgent:   userAgent,
		mode:        mode,
		info:        info,
		handshakeAt: time.Now(),
	}:
	case <-p.chanL.closed:
		_ = tlsConn.Close()
	}
}

func (p *proxy) tunnel(conn net.Conn, br *bufio.Reader, host, port, note string) {
	start := time.Now()
	event := func() Capture {
		c := newEvent("CONNECT", host, port, ":"+port, start)
		c.Scheme = "tcp"
		c.Note = note
		return c
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		logf("dial %s:%s: %v", host, port, err)
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		_ = conn.Close()
		c := event()
		c.Status = 502
		c.Error = err.Error()
		c.ErrorPhase = dialPhase(err)
		captures.add(c)
		return
	}
	client, err := acceptConnect(conn, br)
	if err != nil {
		_ = upstream.Close()
		_ = conn.Close()
		return
	}
	c := event()
	c.Status = 200
	c.ServerAddress = upstream.RemoteAddr().String()
	connectMS := millis(time.Since(start))
	c.Timings = &Timings{Blocked: -1, DNS: -1, Connect: connectMS, SSL: -1}
	captures.add(c)

	defer p.trackRaw(conn)()
	defer p.trackRaw(upstream)()
	up, down := relay(client, conn, upstream)
	logf("tunnel %s:%s closed after %s (up=%dB, down=%dB)", host, port, time.Since(start).Round(time.Millisecond), up, down)
}

// relay copies both ways and passes on half-closes, so that one side finishing
// its upload does not cut off the other side's reply.
func relay(client io.Reader, clientConn, upstream net.Conn) (up, down int64) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var err error
		up, err = io.Copy(upstream, client)
		finishCopy(upstream, clientConn, err)
	}()
	var err error
	down, err = io.Copy(clientConn, upstream)
	finishCopy(clientConn, upstream, err)
	wg.Wait()
	_ = upstream.Close()
	_ = clientConn.Close()
	return up, down
}

func finishCopy(dst, src net.Conn, err error) {
	if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
		if cw.CloseWrite() == nil {
			return
		}
	}
	_ = dst.Close()
	_ = src.Close()
}
