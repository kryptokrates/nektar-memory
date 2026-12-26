package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/kryptokrates/nektar-core/ipc"
)

// IPCFlags holds peer-authenticated IPC listener flags for `nektar-memory serve`.
type IPCFlags = ipc.Flags

// BindIPCFlags registers `-ipc`, `-allow-sid`, and `-allow-uid` on fs.
func BindIPCFlags(fs *flag.FlagSet, f *IPCFlags) {
	ipc.BindFlags(fs, f, os.Getenv("NEKTAR_MEMORY_IPC"))
}

// BuildIPCPeerPolicy parses comma-separated Windows SIDs / POSIX UIDs for a peer-authenticated
// IPC listener (defaulting to the current Windows user SID when unset).
func BuildIPCPeerPolicy(allowSID, allowUID string) (ipc.PeerPolicy, error) {
	return ipc.BuildPeerPolicy(allowSID, allowUID)
}

// ListenAndServeIPC serves s strictly over a kernel-verified peer-authenticated OS IPC endpoint
// (Windows Named Pipe or Unix domain socket) without requiring bearer-token files on disk.
func (s *Server) ListenAndServeIPC(ctx context.Context, endpoint, allowSID, allowUID string) error {
	ln, httpSrv, err := ipc.ListenAndServe(endpoint, allowSID, allowUID, s)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
		_ = ln.Close()
	}()
	fmt.Fprintf(os.Stderr, "nektar-memory %s listening on ipc %s (network=%s dataDir=%s)\n", s.Version, endpoint, s.App.Network, s.App.DataDir)
	listenErr := httpSrv.Serve(ln)
	<-done
	if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
		return listenErr
	}
	return nil
}
