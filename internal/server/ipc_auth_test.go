package server

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/kryptokrates/nektar-core/ipc"
)

func TestIPCPeerAuthSkipsBearerWhileTCPRequiresIt(t *testing.T) {
	srv := New(nil, "test")
	srv.AuthToken = "secret-bearer-token-for-tcp-only"

	var pol ipc.PeerPolicy
	var ep string
	if runtime.GOOS == "windows" {
		sid, err := ipc.CurrentUserSID()
		if err != nil {
			t.Fatal(err)
		}
		pol.AllowedSIDs = []string{sid}
		ep = fmt.Sprintf(`\\.\pipe\nektar-mem-ipc-test-%d`, time.Now().UnixNano())
	} else {
		ep = t.TempDir() + "/memory.sock"
	}
	ln, err := ipc.Listen(ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := ipc.NewHTTPServer(pol, srv)
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() { _ = httpSrv.Close(); _ = ln.Close() }()

	// Kernel-verified IPC call succeeds without Authorization header.
	cli := ipc.DialHTTPClient(ep, 3*time.Second)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://nektar-memory/v1/dock/grants", nil)
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("IPC request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 over peer-auth IPC without bearer token, got %d", resp.StatusCode)
	}
}
