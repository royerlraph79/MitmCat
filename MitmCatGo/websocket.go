package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const maxWebSocketMessage = 256 << 10

// wsMessage uses the field names of Chrome's _webSocketMessages HAR extension.
type wsMessage struct {
	Type      string  `json:"type"`
	Time      float64 `json:"time"`
	Opcode    int     `json:"opcode"`
	Data      string  `json:"data"`
	Truncated bool    `json:"truncated,omitempty"`
}

// wsLog appends one JSON message per line to the capture's spool file.
type wsLog struct {
	mu      sync.Mutex
	file    *os.File
	written int64
}

func (s *captureStore) openWSLog(id int64) *wsLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		return &wsLog{}
	}
	f, err := os.OpenFile(s.path(id, "ws"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return &wsLog{}
	}
	return &wsLog{file: f}
}

func (l *wsLog) add(m wsMessage) {
	data, err := json.Marshal(m)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil || l.written+int64(len(data)) > maxStoredBody {
		return
	}
	n, _ := l.file.Write(append(data, '\n'))
	l.written += int64(n)
}

func (l *wsLog) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

// wsParser follows one direction of a WebSocket stream. It only observes: the
// bytes are relayed untouched whatever it makes of them.
type wsParser struct {
	direction string
	emit      func(wsMessage)

	header  []byte
	remain  uint64
	mask    [4]byte
	masked  bool
	maskPos int
	fin     bool
	opcode  int // of the frame in progress
	inFrame bool

	message   []byte // fragments of a data message
	msgOpcode int
	control   []byte
	truncated bool
}

func (w *wsParser) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if !w.inFrame {
			w.header = append(w.header, p[0])
			p = p[1:]
			if w.parseHeader() && w.remain == 0 {
				w.endFrame()
			}
			continue
		}
		take := min(uint64(len(p)), w.remain)
		w.payload(p[:take])
		p = p[take:]
		w.remain -= take
		if w.remain == 0 {
			w.endFrame()
		}
	}
	return n, nil
}

func (w *wsParser) parseHeader() bool {
	h := w.header
	if len(h) < 2 {
		return false
	}
	length := uint64(h[1] & 0x7f)
	need := 2
	switch length {
	case 126:
		need += 2
	case 127:
		need += 8
	}
	w.masked = h[1]&0x80 != 0
	maskAt := need
	if w.masked {
		need += 4
	}
	if len(h) < need {
		return false
	}
	switch length {
	case 126:
		length = uint64(binary.BigEndian.Uint16(h[2:]))
	case 127:
		length = binary.BigEndian.Uint64(h[2:])
	}
	if w.masked {
		copy(w.mask[:], h[maskAt:need])
	}
	w.maskPos = 0
	w.fin = h[0]&0x80 != 0
	w.opcode = int(h[0] & 0x0f)
	if w.opcode == 1 || w.opcode == 2 {
		w.msgOpcode = w.opcode
		w.message = nil
		w.truncated = false
	}
	w.control = nil
	w.remain = length
	w.inFrame = true
	w.header = w.header[:0]
	return true
}

func (w *wsParser) payload(p []byte) {
	buf := &w.message
	if w.opcode >= 8 {
		buf = &w.control
	}
	for _, b := range p {
		if w.masked {
			b ^= w.mask[w.maskPos&3]
			w.maskPos++
		}
		if len(*buf) < maxWebSocketMessage {
			*buf = append(*buf, b)
		} else if w.opcode < 8 {
			w.truncated = true
		}
	}
}

func (w *wsParser) endFrame() {
	w.inFrame = false
	opcode, data, truncated := w.msgOpcode, w.message, w.truncated
	if w.opcode >= 8 {
		opcode, data, truncated = w.opcode, w.control, false
	} else if !w.fin {
		return
	} else {
		w.message = nil
	}
	m := wsMessage{
		Type:      w.direction,
		Time:      float64(time.Now().UnixMicro()) / 1e6,
		Opcode:    opcode,
		Truncated: truncated,
	}
	if opcode == 1 && (utf8.Valid(data) || truncated) {
		m.Data = strings.ToValidUTF8(string(data), "\uFFFD")
	} else {
		m.Data = base64.StdEncoding.EncodeToString(data)
	}
	w.emit(m)
}

// serveUpgrade relays a connection after 101 Switching Protocols. The capture
// is recorded at once, since such connections can outlive the session;
// messages are appended while it runs.
func (p *proxy) serveUpgrade(w http.ResponseWriter, resp *http.Response, protocol string, finish func() int64) {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	hijacker, canHijack := w.(http.Hijacker)
	if !ok || !canHijack {
		http.Error(w, "mitmcat: cannot upgrade", http.StatusBadGateway)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "mitmcat: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer client.Close()
	defer p.trackRaw(client)()
	_ = client.SetDeadline(time.Time{})

	id := finish()
	head := &http.Response{
		StatusCode: resp.StatusCode, Status: resp.Status,
		ProtoMajor: 1, ProtoMinor: 1, Header: resp.Header,
	}
	if err := head.Write(client); err != nil {
		return
	}

	record := func(string) io.Writer { return io.Discard }
	if strings.EqualFold(protocol, "websocket") && resp.Header.Get("Sec-Websocket-Extensions") == "" {
		messages := captures.openWSLog(id)
		defer messages.close()
		record = func(direction string) io.Writer {
			return &wsParser{direction: direction, emit: messages.add}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, io.TeeReader(buffered, record("send")))
		_ = upstream.Close()
	}()
	_, _ = io.Copy(client, io.TeeReader(upstream, record("receive")))
	_ = client.Close()
	<-done
}

var _ net.Conn = (*mitmTrackConn)(nil)
