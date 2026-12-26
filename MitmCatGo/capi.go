package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"runtime/debug"
	"sync"
	"unsafe"
)

var (
	cAPIMu  sync.Mutex
	memOnce sync.Once
)

func configureExtensionMemory() {
	memOnce.Do(func() {
		// iOS Network Extensions have a strict ~50 MiB Jetsam limit.
		debug.SetGCPercent(25)
		debug.SetMemoryLimit(24 << 20)
	})
}

//export mitmcat_set_control_token
func mitmcat_set_control_token(token *C.char) {
	if token == nil {
		setControlToken("")
		return
	}
	setControlToken(C.GoString(token))
}

// mitmcat_set_dirs selects the persistent directory for the CA and the
// disposable directory for captured bodies. Call it before mitmcat_start.
//
//export mitmcat_set_dirs
func mitmcat_set_dirs(data *C.char, spool *C.char) C.int {
	if data != nil {
		setDataDir(C.GoString(data))
	}
	if spool != nil {
		if err := captures.setDir(C.GoString(spool)); err != nil {
			logf("capture spool unavailable: %v; keeping previews only", err)
			return -1
		}
	}
	return 0
}

//export mitmcat_start
func mitmcat_start(port C.int, logPath *C.char) C.int {
	cAPIMu.Lock()
	defer cAPIMu.Unlock()
	configureExtensionMemory()
	if logPath != nil && *logPath != 0 {
		setLogPath(C.GoString(logPath))
	}
	if port <= 0 || port > 65535 {
		return -1
	}
	if err := startMitm(int(port)); err != nil {
		logf("start failed: %v", err)
		return -1
	}
	logf("proxy started on 127.0.0.1:%d", int(port))
	return 0
}

//export mitmcat_stop
func mitmcat_stop() {
	cAPIMu.Lock()
	defer cAPIMu.Unlock()
	stopMitm()
	logf("proxy stopped")
}

//export mitmcat_captures_json
func mitmcat_captures_json() *C.char {
	return C.CString(capturesJSON())
}

//export mitmcat_captures_since_json
func mitmcat_captures_since_json(afterID C.longlong) *C.char {
	return C.CString(capturesSinceJSON(int64(afterID)))
}

// mitmcat_body_chunk returns a malloc'd buffer: one status byte (1 = found),
// then up to 256 KiB of the body. Release it with mitmcat_free_string.
//
//export mitmcat_body_chunk
func mitmcat_body_chunk(id C.longlong, part *C.char, offset C.longlong, outLen *C.longlong) *C.char {
	reply := bodyChunkReply(int64(id), C.GoString(part), int64(offset))
	*outLen = C.longlong(len(reply))
	return (*C.char)(C.CBytes(reply))
}

//export mitmcat_ca_pem
func mitmcat_ca_pem() *C.char {
	serverMu.Lock()
	inst := activeServer
	serverMu.Unlock()
	if inst == nil {
		return C.CString("")
	}
	return C.CString(inst.proxy.ca.certPEM())
}

//export mitmcat_clear_captures
func mitmcat_clear_captures() {
	captures.clear()
}

//export mitmcat_log_tail
func mitmcat_log_tail() *C.char {
	return C.CString(readLogTail(64 * 1024))
}

//export mitmcat_clear_log
func mitmcat_clear_log() {
	clearLog()
}

//export mitmcat_free_string
func mitmcat_free_string(p *C.char) {
	C.free(unsafe.Pointer(p))
}

func main() {}
