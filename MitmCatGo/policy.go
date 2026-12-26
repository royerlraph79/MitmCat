package main

import (
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"
)

// leafMode is the kind of certificate a client is shown.
type leafMode int

const (
	// leafMalformed is the CVE-2026-114015 leaf plus the genuine chain. Only
	// Apple's own TLS stack can accept it.
	leafMalformed leafMode = iota
	// leafCA is a normal leaf signed by the local CA.
	leafCA
)

func (m leafMode) String() string {
	if m == leafCA {
		return "local-ca"
	}
	return "malformed-leaf"
}

// failureClass says what a failed client handshake tells us.
type failureClass int

const (
	failureCertificate failureClass = iota // the client refused our certificate
	failureProtocol                        // no common TLS version, cipher or ALPN
	failureAbrupt                          // closed without saying why
	failureOther                           // timeouts and local errors: no evidence
)

func (c failureClass) String() string {
	switch c {
	case failureCertificate:
		return "certificate-rejected"
	case failureProtocol:
		return "protocol-mismatch"
	case failureAbrupt:
		return "connection-closed"
	default:
		return "other"
	}
}

// TLS alert descriptions, RFC 8446 section 6.
var alertNames = map[int]string{
	0:   "close_notify",
	10:  "unexpected_message",
	20:  "bad_record_mac",
	40:  "handshake_failure",
	42:  "bad_certificate",
	43:  "unsupported_certificate",
	44:  "certificate_revoked",
	45:  "certificate_expired",
	46:  "certificate_unknown",
	47:  "illegal_parameter",
	48:  "unknown_ca",
	49:  "access_denied",
	50:  "decode_error",
	51:  "decrypt_error",
	70:  "protocol_version",
	71:  "insufficient_security",
	80:  "internal_error",
	86:  "inappropriate_fallback",
	90:  "user_canceled",
	109: "missing_extension",
	110: "unsupported_extension",
	112: "unrecognized_name",
	113: "bad_certificate_status_response",
	116: "certificate_required",
	120: "no_application_protocol",
	121: "ech_required",
}

// remoteAlert returns the alert the client sent, or -1. crypto/tls wraps it in
// a net.OpError whose inner type is an unexported uint8.
func remoteAlert(err error) int {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "remote error" || op.Err == nil {
		return -1
	}
	if v := reflect.ValueOf(op.Err); v.Kind() == reflect.Uint8 {
		return int(v.Uint())
	}
	return -1
}

func classifyHandshakeError(err error) (failureClass, int) {
	if alert := remoteAlert(err); alert >= 0 {
		switch alert {
		case 42, 43, 44, 45, 46, 48, 49, 113:
			return failureCertificate, alert
		case 0, 90:
			return failureAbrupt, alert
		default:
			return failureProtocol, alert
		}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return failureOther, -1
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return failureAbrupt, -1
	}
	if strings.HasPrefix(err.Error(), "tls:") {
		return failureProtocol, -1
	}
	return failureOther, -1
}

type policyAction int

const (
	actionNone policyAction = iota
	actionUseCA
	actionBypass
)

const (
	bypassDuration = 10 * time.Minute
	strikeWindow   = 15 * time.Second
	maxPolicyKeys  = 2048
)

type hostPolicy struct {
	mode        leafMode
	worked      bool
	bypassUntil time.Time
	reason      string
	strikes     int
	windowEnd   time.Time
}

type clientPolicy struct {
	mode            leafMode
	malformedWorked bool
}

// tlsPolicy remembers, per client app and host, which certificate to present
// and when to stop intercepting. Clients are told apart by the User-Agent of
// their CONNECT request, so one app's rejection never affects another app
// talking to the same host.
type tlsPolicy struct {
	mu      sync.Mutex
	hosts   map[string]*hostPolicy
	clients map[string]*clientPolicy
	now     func() time.Time
}

func newTLSPolicy() *tlsPolicy {
	return &tlsPolicy{
		hosts:   map[string]*hostPolicy{},
		clients: map[string]*clientPolicy{},
		now:     time.Now,
	}
}

// bundlesOwnTLS reports whether a client is known to parse certificates itself.
// Cronet rejects the malformed leaf while building its X509Certificate
// (ERR_SSL_SERVER_CERT_BAD_FORMAT), so trying it first only costs a failure.
func bundlesOwnTLS(userAgent string) bool {
	return strings.Contains(strings.ToLower(userAgent), "cronet")
}

func (t *tlsPolicy) client(ua string) *clientPolicy {
	c, ok := t.clients[ua]
	if !ok {
		if len(t.clients) >= maxPolicyKeys {
			t.clients = map[string]*clientPolicy{}
		}
		c = &clientPolicy{}
		if bundlesOwnTLS(ua) {
			c.mode = leafCA
		}
		t.clients[ua] = c
	}
	return c
}

func (t *tlsPolicy) host(ua, host string) *hostPolicy {
	key := ua + "\x00" + host
	h, ok := t.hosts[key]
	if !ok {
		if len(t.hosts) >= maxPolicyKeys {
			t.hosts = map[string]*hostPolicy{}
		}
		h = &hostPolicy{mode: t.client(ua).mode}
		t.hosts[key] = h
	}
	return h
}

// decide returns the leaf to present, or bypass with the reason for it.
func (t *tlsPolicy) decide(ua, host string) (mode leafMode, bypass bool, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.host(ua, host)
	if !h.bypassUntil.IsZero() {
		if t.now().Before(h.bypassUntil) {
			return h.mode, true, h.reason
		}
		h.bypassUntil = time.Time{}
		h.strikes = 0
	}
	return h.mode, false, ""
}

func (t *tlsPolicy) success(ua, host string, mode leafMode) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.host(ua, host)
	if h.mode == mode {
		h.worked = true
		h.strikes = 0
	}
	if mode == leafMalformed {
		t.client(ua).malformedWorked = true
	}
}

func (t *tlsPolicy) forceBypass(ua, host, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.host(ua, host)
	h.bypassUntil = t.now().Add(bypassDuration)
	h.reason = reason
}

// failure records a handshake that failed while mode was being presented.
//
// A certificate alert is conclusive for a host that never worked. Anything
// vaguer needs repeating, because apps routinely abandon connections they
// opened speculatively. A host that did work needs three strikes.
func (t *tlsPolicy) failure(ua, host string, mode leafMode, class failureClass, reason string) policyAction {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.host(ua, host)
	now := t.now()
	if class == failureOther || h.mode != mode || now.Before(h.bypassUntil) {
		return actionNone // no evidence, or a straggler from before the last switch
	}
	if h.strikes == 0 || now.After(h.windowEnd) {
		h.strikes = 0
		h.windowEnd = now.Add(strikeWindow)
	}
	h.strikes++
	needed := 2
	if class == failureCertificate {
		needed = 1
	}
	if h.worked {
		needed = 3
	}
	if h.strikes < needed {
		return actionNone
	}
	h.strikes = 0
	if mode == leafMalformed && class != failureProtocol {
		h.mode = leafCA
		h.worked = false
		if c := t.client(ua); class == failureCertificate && !c.malformedWorked {
			c.mode = leafCA
		}
		return actionUseCA
	}
	h.bypassUntil = now.Add(bypassDuration)
	h.reason = reason
	return actionBypass
}
