package vmmrpc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// MaxFrameBytes bounds every length-prefixed host<->MicroVM RPC frame (OCW-012).
const MaxFrameBytes uint32 = 1 << 20 // 1 MiB

// ForbiddenOverrides lists caller-supplied fields unconditionally rejected to
// prevent Armadin-style privilege/egress escapes (THREAT-03 / TEST-RPC-01).
var ForbiddenOverrides = []string{
	"isresume",
	"user",
	"uid",
	"gid",
	"alloweddomains",
	"mounts",
	"privileged",
	"unshare",
	"netmode",
}

// Request represents a framed JSON RPC request over vsock or 0600 UDS.
type Request struct {
	ID     string         `json:"id"`
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

// Response represents a framed JSON RPC response.
type Response struct {
	ID     string         `json:"id"`
	OK     bool           `json:"ok"`
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

// WriteFrame writes `[4-byte big-endian length][JSON payload]`.
func WriteFrame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if uint32(len(data)) > MaxFrameBytes {
		return fmt.Errorf("ERR_RPC_FRAME_TOO_LARGE: %d > %d", len(data), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// ReadFrame reads `[4-byte big-endian length][JSON payload]` strictly capped at MaxFrameBytes.
func ReadFrame(r io.Reader, out any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrameBytes {
		return fmt.Errorf("ERR_RPC_FRAME_SIZE_INVALID: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, out)
}

// ValidateRequest enforces strict case-insensitive server-side parameter authorization (THREAT-03).
func ValidateRequest(req Request) error {
	if req.Method == "" {
		return errors.New("ERR_RPC_INVALID: empty method")
	}
	switch req.Method {
	case "health.ping", "session.init", "process.spawn", "process.stdin", "process.kill", "session.destroy":
	default:
		return fmt.Errorf("ERR_RPC_METHOD_DENIED: %q", req.Method)
	}
	for k := range req.Params {
		lower := strings.ToLower(strings.TrimSpace(k))
		for _, forbidden := range ForbiddenOverrides {
			if lower == forbidden {
				return fmt.Errorf("ERR_RPC_PARAM_FORBIDDEN: override %q rejected (THREAT-03)", k)
			}
		}
	}
	return nil
}

// HandleOne reads one framed RPC request, validates it server-side, dispatches, and responds.
func HandleOne(rw io.ReadWriter, execFn func(Request) (map[string]any, error)) error {
	var req Request
	if err := ReadFrame(rw, &req); err != nil {
		return err
	}
	if err := ValidateRequest(req); err != nil {
		return WriteFrame(rw, Response{ID: req.ID, OK: false, Error: err.Error()})
	}
	if req.Method == "health.ping" {
		return WriteFrame(rw, Response{ID: req.ID, OK: true, Result: map[string]any{"pong": true}})
	}
	result, err := execFn(req)
	if err != nil {
		return WriteFrame(rw, Response{ID: req.ID, OK: false, Error: err.Error()})
	}
	return WriteFrame(rw, Response{ID: req.ID, OK: true, Result: result})
}
