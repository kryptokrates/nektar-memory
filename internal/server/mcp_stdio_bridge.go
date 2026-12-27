package server

import (
	"context"
	"io"

	"github.com/kryptokrates/nektar-memory/internal/server/stdiobridge"
)

func ReadLocalMemoryHTTPToken(dataDir string) string {
	return stdiobridge.ReadLocalMemoryHTTPToken(dataDir)
}

func BridgeStdioToHTTPWithClient(ctx context.Context, r io.Reader, w io.Writer, baseURL, token, clientID string) error {
	return stdiobridge.BridgeStdioToHTTPWithClient(ctx, r, w, baseURL, token, clientID)
}
