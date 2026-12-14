package nektarmemory

import "embed"

// EmbeddedAdaptersFS bundles universal skill, rule, MCP bundle, and plugin adapter templates
// directly into the single static Go binary so `nektar-memory dock` works offline.
//
//go:embed skills/nektar-memory/SKILL.md
//go:embed .cursor-plugin/rules/nektar-memory.mdc
//go:embed packaging/mcpb/manifest.json.tmpl
//go:embed integrations/openclaw/index.mjs integrations/openclaw/openclaw.plugin.json integrations/openclaw/package.json integrations/openclaw/README.md
var EmbeddedAdaptersFS embed.FS
