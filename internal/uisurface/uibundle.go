package uisurface

import _ "embed"

//go:embed assets/memory_app.html
var embeddedMemoryAppHTML string

// MemoryAppHTML returns the self-contained single-file HTML5 UI bundle (`text/html;profile=mcp-app`)
// that runs identically inside SEP-1865 MCP Apps hosts (Claude Desktop, Cursor, VS Code, Antigravity)
// over postMessage JSON-RPC AND directly in Nektar Desktop, Obsidian, or local Web apps over POST /v1/rpc.
func MemoryAppHTML() string {
	return embeddedMemoryAppHTML
}
