package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/ipc"
)

// IPCFlags holds peer-authenticated IPC listener flags for `nektar-memory serve`.
type IPCFlags struct {
	Endpoint string
	AllowSID string
	AllowUID string
}

// BindIPCFlags registers `-ipc`, `-allow-sid`, and `-allow-uid` on fs.
func BindIPCFlags(fs *flag.FlagSet, f *IPCFlags) {
	fs.StringVar(&f.Endpoint, "ipc", os.Getenv("NEKTAR_MEMORY_IPC"), "Peer-authenticated IPC endpoint (Named Pipe or Unix socket)")
	fs.StringVar(&f.AllowSID, "allow-sid", "", "Comma-separated authorized client Windows SIDs for -ipc")
	fs.StringVar(&f.AllowUID, "allow-uid", "", "Comma-separated authorized client POSIX UIDs for -ipc")
}

// BuildIPCPeerPolicy parses comma-separated Windows SIDs / POSIX UIDs for a peer-authenticated
// IPC listener (defaulting to the current Windows user SID when unset).
func BuildIPCPeerPolicy(allowSID, allowUID string) (ipc.PeerPolicy, error) {
	var pol ipc.PeerPolicy
	if raw := strings.TrimSpace(allowUID); raw != "" {
		for s := range strings.SplitSeq(raw, ",") {
			if t := strings.TrimSpace(s); t != "" {
				uid, err := strconv.Atoi(t)
				if err != nil {
					return pol, fmt.Errorf("invalid allow-uid %q: %w", t, err)
				}
				pol.AllowedUIDs = append(pol.AllowedUIDs, uid)
			}
		}
	}
	if runtime.GOOS == "windows" {
		if raw := strings.TrimSpace(allowSID); raw != "" {
			for s := range strings.SplitSeq(raw, ",") {
				if t := strings.TrimSpace(s); t != "" {
					pol.AllowedSIDs = append(pol.AllowedSIDs, t)
				}
			}
		} else if sid, err := ipc.CurrentUserSID(); err == nil && sid != "" {
			pol.AllowedSIDs = []string{sid}
		}
	}
	return pol, nil
}

// ListenAndServeIPC serves s strictly over a kernel-verified peer-authenticated OS IPC endpoint
// (Windows Named Pipe or Unix domain socket) without requiring bearer-token files on disk.
func (s *Server) ListenAndServeIPC(ctx context.Context, endpoint, allowSID, allowUID string) error {
	pol, err := BuildIPCPeerPolicy(allowSID, allowUID)
	if err != nil {
		return err
	}
	ln, err := ipc.Listen(endpoint, pol)
	if err != nil {
		return fmt.Errorf("serve ipc %s: %w", endpoint, err)
	}
	httpSrv := ipc.NewHTTPServer(pol, s)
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
