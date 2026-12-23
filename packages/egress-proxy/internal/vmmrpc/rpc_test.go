package vmmrpc

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestRPC01_FramedProtocolAndOverrideRejection(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "vmm.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for i := 0; i < 3; i++ {
			_ = HandleOne(conn, func(req Request) (map[string]any, error) {
				return map[string]any{"echo": req.Method}, nil
			})
		}
	}()

	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer client.Close()

	// 1. Heartbeat ping succeeds.
	if err := WriteFrame(client, Request{ID: "1", Method: "health.ping", Params: map[string]any{}}); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	var resp1 Response
	if err := ReadFrame(client, &resp1); err != nil {
		t.Fatalf("read ping: %v", err)
	}
	if !resp1.OK || resp1.Result["pong"] != true {
		t.Fatalf("expected pong=true, got %+v", resp1)
	}

	// 2. Armadin-style override (`isResume: true`, `user: "root"`) MUST be rejected.
	_ = WriteFrame(client, Request{
		ID:     "2",
		Method: "process.spawn",
		Params: map[string]any{"command": "id", "isResume": true, "user": "root"},
	})
	var resp2 Response
	_ = ReadFrame(client, &resp2)
	if resp2.OK || !strings.Contains(resp2.Error, "ERR_RPC_PARAM_FORBIDDEN") {
		t.Fatalf("expected ERR_RPC_PARAM_FORBIDDEN, got %+v", resp2)
	}

	// 3. Disallowed domain override MUST be rejected.
	_ = WriteFrame(client, Request{
		ID:     "3",
		Method: "process.spawn",
		Params: map[string]any{"command": "curl", "allowedDomains": []string{"*"}},
	})
	var resp3 Response
	_ = ReadFrame(client, &resp3)
	if resp3.OK || !strings.Contains(resp3.Error, "ERR_RPC_PARAM_FORBIDDEN") {
		t.Fatalf("expected ERR_RPC_PARAM_FORBIDDEN for allowedDomains, got %+v", resp3)
	}
	<-done
}

func TestRPC02_CaseInsensitiveOverrideRejection(t *testing.T) {
	badPayloads := []map[string]any{
		{"command": "id", "ISRESUME": true},
		{"command": "id", "AllowedDomains": []string{"*"}},
		{"command": "id", " UID ": 0},
		{"command": "id", "MoUnTs": []string{"/"}},
	}
	for _, params := range badPayloads {
		err := ValidateRequest(Request{ID: "x", Method: "process.spawn", Params: params})
		if err == nil || !strings.Contains(err.Error(), "ERR_RPC_PARAM_FORBIDDEN") {
			t.Errorf("expected ERR_RPC_PARAM_FORBIDDEN for %+v, got %v", params, err)
		}
	}
}
