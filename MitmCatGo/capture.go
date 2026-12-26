package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Timings are HAR phases in milliseconds; -1 means "did not happen".
// As in HAR, Connect includes SSL.
type Timings struct {
	Blocked float64 `json:"blocked"`
	DNS     float64 `json:"dns"`
	Connect float64 `json:"connect"`
	SSL     float64 `json:"ssl"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// TLSInfo describes both sides of an intercepted connection.
type TLSInfo struct {
	SNI           string   `json:"sni,omitempty"`
	ClientVersion string   `json:"clientVersion,omitempty"`
	ClientCipher  string   `json:"clientCipher,omitempty"`
	ClientALPN    []string `json:"clientAlpn,omitempty"`
	Certificate   string   `json:"certificate,omitempty"`
	ServerVersion string   `json:"serverVersion,omitempty"`
	ServerCipher  string   `json:"serverCipher,omitempty"`
	ServerALPN    string   `json:"serverAlpn,omitempty"`
	Alert         string   `json:"alert,omitempty"`
}

// BodyInfo describes the spooled copy of a body. A nil BodyInfo means the
// message had no body; Stored == false means there was one but no copy exists.
type BodyInfo struct {
	Captured  int64 `json:"captured"`
	Truncated bool  `json:"truncated,omitempty"`
	Stored    bool  `json:"stored"`
}

type Capture struct {
	ID          int64               `json:"id"`
	Time        string              `json:"time"`
	Method      string              `json:"method"`
	Scheme      string              `json:"scheme"`
	Host        string              `json:"host"`
	Path        string              `json:"path"`
	Status      int                 `json:"status"`
	DurationMS  int64               `json:"durationMs"`
	ReqSize     int64               `json:"reqSize"`
	RespSize    int64               `json:"respSize"`
	ReqHeaders  map[string][]string `json:"reqHeaders"`
	RespHeaders map[string][]string `json:"respHeaders"`
	ReqPreview  string              `json:"reqPreview"`
	RespPreview string              `json:"respPreview"`
	Error       string              `json:"error,omitempty"`

	StartedAt         string              `json:"startedAt,omitempty"`
	URL               string              `json:"url,omitempty"`
	StatusText        string              `json:"statusText,omitempty"`
	HTTPVersion       string              `json:"httpVersion,omitempty"`
	ClientHTTPVersion string              `json:"clientHttpVersion,omitempty"`
	ServerAddress     string              `json:"serverAddress,omitempty"`
	ConnectionReused  bool                `json:"connectionReused,omitempty"`
	Timings           *Timings            `json:"timings,omitempty"`
	TLS               *TLSInfo            `json:"tls,omitempty"`
	RespTrailers      map[string][]string `json:"respTrailers,omitempty"`
	ReqBody           *BodyInfo           `json:"reqBody,omitempty"`
	RespBody          *BodyInfo           `json:"respBody,omitempty"`
	ErrorPhase        string              `json:"errorPhase,omitempty"`
	Note              string              `json:"note,omitempty"`
}

const (
	maxStoredCaptures = 4000
	maxStoredBody     = 8 << 20
	maxSpoolBytes     = 256 << 20
	maxPageItems      = 100
	maxPageBytes      = 1 << 20
	maxBodyChunk      = 256 << 10
)

// storedCapture is an index entry. With a spool directory the record itself
// lives on disk, because the extension has a small memory limit and the app
// cannot collect captures while iOS keeps it suspended in the background.
type storedCapture struct {
	id     int64
	record *Capture
	bodies int64
}

type captureStore struct {
	mu       sync.Mutex
	items    []storedCapture
	next     int64
	max      int
	dir      string
	bodies   int64
	maxBytes int64
}

func newCaptureStore(max int) *captureStore {
	return &captureStore{max: max, maxBytes: maxSpoolBytes}
}

var bodyParts = map[string]bool{"req": true, "resp": true, "ws": true}

// setDir starts an empty spool in dir. IDs continue after any left by an
// earlier process, since the app asks for "everything after ID n".
func (s *captureStore) setDir(dir string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			base, _, _ := strings.Cut(e.Name(), ".")
			if id, err := strconv.ParseInt(base, 10, 64); err == nil && id > s.next {
				s.next = id
			}
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	s.dir = dir
	s.items = nil
	s.bodies = 0
	return nil
}

func (s *captureStore) path(id int64, ext string) string {
	return filepath.Join(s.dir, strconv.FormatInt(id, 10)+"."+ext)
}

func (s *captureStore) add(c Capture) int64 {
	return s.addWithBodies(c, nil, nil)
}

func (s *captureStore) addWithBodies(c Capture, req, resp *bodyRecorder) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	c.ID = s.next
	if c.Time == "" {
		c.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if c.ReqHeaders == nil {
		c.ReqHeaders = map[string][]string{}
	}
	if c.RespHeaders == nil {
		c.RespHeaders = map[string][]string{}
	}
	item := storedCapture{id: c.ID}
	c.ReqBody = req.commit(s, c.ID, "req")
	c.RespBody = resp.commit(s, c.ID, "resp")
	for _, b := range []*BodyInfo{c.ReqBody, c.RespBody} {
		if b != nil && b.Stored {
			item.bodies += b.Captured
		}
	}
	item.record = &c
	if s.dir != "" {
		if data, err := json.Marshal(c); err == nil {
			if err := os.WriteFile(s.path(c.ID, "json"), data, 0o600); err == nil {
				item.record = nil
			}
		}
	}
	s.items = append(s.items, item)
	s.bodies += item.bodies
	s.evictLocked()
	return c.ID
}

// evictLocked drops the oldest captures beyond the count limit, and the oldest
// bodies beyond the size limit (their metadata stays).
func (s *captureStore) evictLocked() {
	if over := len(s.items) - s.max; over > 0 {
		for _, it := range s.items[:over] {
			s.removeFilesLocked(it.id, true)
			s.bodies -= it.bodies
		}
		s.items = append([]storedCapture(nil), s.items[over:]...)
	}
	for i := 0; s.bodies > s.maxBytes && i < len(s.items); i++ {
		if s.items[i].bodies == 0 {
			continue
		}
		s.removeFilesLocked(s.items[i].id, false)
		s.bodies -= s.items[i].bodies
		s.items[i].bodies = 0
	}
}

func (s *captureStore) removeFilesLocked(id int64, record bool) {
	if s.dir == "" {
		return
	}
	for part := range bodyParts {
		_ = os.Remove(s.path(id, part))
	}
	if record {
		_ = os.Remove(s.path(id, "json"))
	}
}

func (s *captureStore) loadLocked(it storedCapture) (*Capture, int, error) {
	if it.record != nil {
		return it.record, len(it.record.ReqPreview) + len(it.record.RespPreview) + 512, nil
	}
	data, err := os.ReadFile(s.path(it.id, "json"))
	if err != nil {
		return nil, 0, err
	}
	var c Capture
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, 0, err
	}
	return &c, len(data), nil
}

func (s *captureStore) snapshot() []Capture {
	return s.page(0, 0, 0)
}

// page returns the oldest captures after afterID, newest first, stopping at
// maxItems or maxBytes (0 = unlimited). Callers repeat until it is empty.
func (s *captureStore) page(afterID int64, maxItems, maxBytes int) []Capture {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Capture{}
	total := 0
	for _, it := range s.items {
		if it.id <= afterID {
			continue
		}
		c, size, err := s.loadLocked(it)
		if err != nil {
			continue
		}
		if len(out) > 0 && ((maxItems > 0 && len(out) >= maxItems) || (maxBytes > 0 && total+size > maxBytes)) {
			break
		}
		total += size
		out = append(out, *c)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// bodyChunk reads part of a spooled body. An empty result is the end.
func (s *captureStore) bodyChunk(id int64, part string, offset int64) ([]byte, error) {
	s.mu.Lock()
	dir := s.dir
	s.mu.Unlock()
	if dir == "" || !bodyParts[part] || id <= 0 || offset < 0 {
		return nil, os.ErrNotExist
	}
	f, err := os.Open(filepath.Join(dir, strconv.FormatInt(id, 10)+"."+part))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, maxBodyChunk)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

func (s *captureStore) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range s.items {
		s.removeFilesLocked(it.id, true)
	}
	s.items = nil
	s.bodies = 0
}

var captures = newCaptureStore(maxStoredCaptures)

func capturesJSON() string {
	return capturesSinceJSON(0)
}

func capturesSinceJSON(afterID int64) string {
	data, err := json.Marshal(captures.page(afterID, maxPageItems, maxPageBytes))
	if err != nil {
		return "[]"
	}
	return string(data)
}

// bodyRecorder copies a body as it streams past: a short preview in memory and
// up to maxStoredBody bytes on disk. It never fails the transfer. The request
// body may still be read after the response arrived, hence the lock.
type bodyRecorder struct {
	mu      sync.Mutex
	dir     string
	preview []byte
	total   int64
	stored  int64
	file    *os.File
	failed  bool
	done    bool
}

func newBodyRecorder() *bodyRecorder {
	captures.mu.Lock()
	defer captures.mu.Unlock()
	return &bodyRecorder{dir: captures.dir}
}

func (b *bodyRecorder) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done {
		return len(p), nil
	}
	b.total += int64(len(p))
	if room := maxPreviewBytes - len(b.preview); room > 0 {
		b.preview = append(b.preview, p[:min(room, len(p))]...)
	}
	if b.dir == "" || b.failed {
		return len(p), nil
	}
	room := maxStoredBody - b.stored
	if room <= 0 {
		return len(p), nil
	}
	if b.file == nil {
		f, err := os.CreateTemp(b.dir, "tmp-*")
		if err != nil {
			b.failed = true
			return len(p), nil
		}
		b.file = f
	}
	n, err := b.file.Write(p[:min(room, int64(len(p)))])
	b.stored += int64(n)
	if err != nil {
		b.failed = true
	}
	return len(p), nil
}

func (b *bodyRecorder) size() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

func (b *bodyRecorder) previewText() string {
	if b == nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return makePreview(b.preview, b.total)
}

// commit names the spooled file after its capture. Without a spool, a body
// short enough for the preview is not reported as stored either.
func (b *bodyRecorder) commit(s *captureStore, id int64, part string) *BodyInfo {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.done = true
	info := &BodyInfo{Captured: b.stored, Truncated: b.stored < b.total, Stored: b.total == 0}
	if b.file == nil {
		return info
	}
	name := b.file.Name()
	closeErr := b.file.Close()
	b.file = nil
	if closeErr != nil || s.dir != b.dir || os.Rename(name, s.path(id, part)) != nil {
		_ = os.Remove(name)
		info.Captured = 0
		info.Truncated = true
		return info
	}
	info.Stored = true
	return info
}

const maxPreviewBytes = 16 * 1024

func makePreview(data []byte, totalLen int64) string {
	if len(data) == 0 {
		return ""
	}
	fullLen := int(totalLen)
	if fullLen < len(data) {
		fullLen = len(data)
	}
	if len(data) > maxPreviewBytes {
		data = data[:maxPreviewBytes]
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		limit := len(data)
		if limit > 4096 {
			limit = 4096
		}
		return "[binary " + strconv.Itoa(fullLen) + " bytes] base64:" + base64.StdEncoding.EncodeToString(data[:limit])
	}
	text := strings.ToValidUTF8(string(data), "\uFFFD")
	if fullLen > len(data) {
		text += "\n...[truncated]"
	}
	return text
}
