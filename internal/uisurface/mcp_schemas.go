package uisurface

// CompactRememberToolSchema returns the compact MCP JSON schema for `remember`.
func CompactRememberToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"text"},
		"properties": map[string]any{
			"text":          map[string]any{"type": "string", "description": "Markdown fragment text to save"},
			"space":         map[string]any{"type": "string", "description": "Space name (default: personal)"},
			"zone":          map[string]any{"type": "string", "description": "Access Level: context (default) | public | vault"},
			"domain":        map[string]any{"type": "string", "description": "Optional lattice domain tag (e.g. auth, billing, infra)"},
			"path":          map[string]any{"type": "string", "description": "Optional .md path inside the Space"},
			"branch":        map[string]any{"type": "string", "description": "Git branch (default: main)"},
			"supersedes":    map[string]any{"type": "integer", "description": "Optional `seq` of an earlier fragment to supersede append-only"},
			"cwd":           map[string]any{"type": "string", "description": "Optional workspace path to bind <2ms Contextual Drift checks"},
			"origin":        map[string]any{"type": "string", "description": "Optional write channel (local|web|telegram|discord|cron|import)"},
			"dryRun":        map[string]any{"type": "boolean", "description": "Preview [!LOCK] siphons, Secret Door swaps, and PolicyDAG verdict with 0 mutations"},
			"exclude":       map[string]any{"type": "boolean", "description": "Save a durable Ruled Out (::EXCLUDE) card so future sessions do not repeat a rejected idea"},
			"excludeReason": map[string]any{"type": "string", "description": "Why this idea was ruled out (required when exclude=true)"},
			"useInstead":    map[string]any{"type": "string", "description": "Optional preferred alternative when exclude=true"},
			"allProjects":   map[string]any{"type": "boolean", "description": "Save Ruled Out card across all projects (personal Space)"},
			"commitMessage": map[string]any{"type": "string"},
		},
	}
}

// CompactRecallToolSchema returns the compact MCP JSON schema for `recall`.
func CompactRecallToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"query":              map[string]any{"type": "string", "description": "Search query"},
			"space":              map[string]any{"type": "string", "description": "Space name (omit to search across all Spaces)"},
			"domain":             map[string]any{"type": "string", "description": "Optional lattice domain filter"},
			"stratum":            map[string]any{"type": "string", "enum": []string{"all", "primary", "verified", "agent"}, "description": "Truth layer: primary (owner/ingested source docs only) | verified | agent (AI notes) | all"},
			"mode":               map[string]any{"type": "string", "enum": []string{"focused", "exhaustive"}, "description": "focused (default Top-K) | exhaustive (100% snapshot-pinned cursor sweep)"},
			"cursor":             map[string]any{"type": "string", "description": "Next page cursor for mode=exhaustive"},
			"partition":          map[string]any{"type": "string", "description": "Optional k/K slice (e.g. 1/4) for parallel subagent exhaustive sweeps"},
			"includeAnnotations": map[string]any{"type": "boolean", "description": "Attach linked AI notes under primary fragments"},
			"since":              map[string]any{"type": "string", "description": "Optional lower time bound (7d, 24h, ISO date, or Unix sec)"},
			"until":           map[string]any{"type": "string", "description": "Optional upper time bound"},
			"explain":         map[string]any{"type": "boolean", "description": "Include per-arm RRF signal scores and secret-free suppression counts"},
			"ruledOutOnly":    map[string]any{"type": "boolean", "description": "Return only active durable Ruled Out (::EXCLUDE) cards"},
			"branch":          map[string]any{"type": "string", "description": "Git branch (default: main)"},
			"atCommit":        map[string]any{"type": "string", "description": "Optional commit hash or tag for time-travel recall"},
			"cwd":             map[string]any{"type": "string", "description": "Optional workspace path for <2ms Contextual Drift checks"},
			"limit":           map[string]any{"type": "integer"},
			"includeGraph":    map[string]any{"type": "boolean", "description": "Include 1-hop [[wikilinks]]"},
			"includeSessions": map[string]any{"type": "boolean"},
			"excludeStale":    map[string]any{"type": "boolean", "description": "Omit notes whose cited code files were deleted"},
			"anchoredOnly":    map[string]any{"type": "boolean", "description": "Require on-chain anchored notes only (omit unanchored local drafts)"},
		},
	}
}

// CompactSpacesToolSchema returns the compact MCP JSON schema for `spaces`.
func CompactSpacesToolSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"feed", "rpc", "list", "fragments", "history", "lineage", "explore", "pin_authority", "read", "log", "branches", "branch", "diff", "merge", "tag", "tags", "graph", "backlinks", "sessions", "promote_session", "ingest", "materialize"}, "description": "Operation (default: feed — unified All-Spaces Memory view; use 'history' with space+seq to inspect read-only v1..vN diffs & author)"},
			"rpc":         map[string]any{"type": "object", "description": "Parameterless UI RPC payload when action=rpc"},
			"space":       map[string]any{"type": "string", "description": "Space name (omit or 'all' for all Spaces)"},
			"domain":      map[string]any{"type": "string", "description": "Optional domain filter (for fragments/feed)"},
			"zone":        map[string]any{"type": "string", "description": "Optional Access Level filter: public|context|vault"},
			"authority":   map[string]any{"type": "boolean", "description": "Pin/unpin fragment as a Pinned Rule (for pin_authority)"},
			"pinned":      map[string]any{"type": "boolean", "description": "Pin/unpin state (for pin_authority)"},
			"branch":      map[string]any{"type": "string", "description": "Target Git branch (default: main)"},
			"path":        map[string]any{"type": "string", "description": "File path in Space (for read/backlinks/promote_session)"},
			"from":        map[string]any{"type": "string", "description": "Base or incoming Git branch/commit (for branch/diff/merge)"},
			"to":          map[string]any{"type": "string", "description": "Target Git branch/commit (for diff)"},
			"folderPath":  map[string]any{"type": "string", "description": "Local folder path to import (for ingest)"},
			"outPath":     map[string]any{"type": "string", "description": "Destination folder path (for materialize)"},
			"format":      map[string]any{"type": "string", "enum": []string{"auto", "md", "txt", "llms-txt"}, "description": "Output format (for materialize)"},
			"atCommit":    map[string]any{"type": "string", "description": "Commit hash or tag (for read/tag/materialize)"},
			"strategy":    map[string]any{"type": "string", "description": "Conflict resolution: ours|theirs (for merge)"},
			"resolutions": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
			"tag":         map[string]any{"type": "string", "description": "Tag name (for tag)"},
			"message":     map[string]any{"type": "string", "description": "Commit/tag message"},
			"sessionId":   map[string]any{"type": "string", "description": "Captured session ID (for promote_session)"},
			"query":       map[string]any{"type": "string", "description": "Filter query (for sessions)"},
			"seq":         map[string]any{"type": "integer", "description": "Note seq (for backlinks)"},
			"force":       map[string]any{"type": "boolean"},
		},
	}
}

// CompactHygieneToolSchema returns the compact MCP JSON schema for `hygiene`.
func CompactHygieneToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"summary", "defense_digest", "ruled_out_candidates", "verify_workspace", "undo", "list_undo", "confirm", "refute", "forget", "consolidate", "audit", "doors", "clients", "sync"}},
			"space":     map[string]any{"type": "string", "description": "Optional Space name (also selects the matching Secret Door namespace for action=doors)"},
			"seq":       map[string]any{"type": "integer", "description": "Note seq (for confirm/refute/forget)"},
			"message":   map[string]any{"type": "string", "description": "Reason when refuting an outdated note"},
			"cwd":       map[string]any{"type": "string", "description": "Workspace directory (for verify_workspace)"},
			"captureId": map[string]any{"type": "string", "description": "Optional capture ID from list_undo (omit to undo latest)"},
			"branch":    map[string]any{"type": "string", "description": "Branch name (for consolidate)"},
			"limit":     map[string]any{"type": "integer", "description": "Max entries for audit (default: 25)"},
			"trigger":   map[string]any{"type": "boolean", "description": "For action=sync: set true to trigger immediate sync across already-paired devices"},
		},
	}
}

// CompactHandoffToolSchema returns the compact MCP JSON schema for `handoff`.
func CompactHandoffToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":            map[string]any{"type": "string", "enum": []string{"pr_proof", "share", "adopt", "boot_packet", "paste_packet", "handoff_review", "promote_to_judge", "issue_keyring", "list_keyrings", "revoke_keyring", "simulate_view", "rotate_epoch", "market_policy", "market_discover", "market_publish", "market_retract", "market_buy", "market_bounty", "market_reclaim", "market_history"}},
			"space":             map[string]any{"type": "string", "description": "Space name"},
			"zone":              map[string]any{"type": "string", "description": "Max Access Level for Clearance KeyRing export: public | context"},
			"branch":            map[string]any{"type": "string"},
			"seq":               map[string]any{"type": "integer", "description": "Fragment seq (for pr_proof/share/promote_to_judge)"},
			"templateKind":      map[string]any{"type": "string", "description": "Rule template: auto|forbid_cmd|forbid_write|mangle"},
			"targetPattern":     map[string]any{"type": "string", "description": "Command/target substring or Mangle clause for promote_to_judge"},
			"clearanceRoot":     map[string]any{"type": "string", "description": "Clearance KeyRing clearanceRoot (for revoke_keyring/simulate_view)"},
			"viewerKind":        map[string]any{"type": "string", "description": "owner|agent|untrusted|keyring (for simulate_view)"},
			"sessionId":         map[string]any{"type": "string", "description": "Session ID (for pr_proof/share)"},
			"text":              map[string]any{"type": "string", "description": "Summary or handoff packet text"},
			"cardSource":        map[string]any{"type": "string", "description": "MemoryPacket path, base64:..., or 'inbox'"},
			"recipientPubHex":   map[string]any{"type": "string", "description": "Recipient handle, alias, or 66-hex pubkey"},
			"paymentCommitment": map[string]any{"type": "string", "description": "Blinded sha256:<64-hex> payment commitment"},
			"deliver":           map[string]any{"type": "boolean", "description": "Seal and deliver via LightBSV bbox"},
			"inbox":             map[string]any{"type": "boolean", "description": "Drain incoming bbox MemoryPackets into quarantine"},
			"hubUrl":            map[string]any{"type": "string", "description": "Overlay Hub URL"},
			"offline":           map[string]any{"type": "boolean", "description": "Import offline into quarantine"},
			"path":              map[string]any{"type": "string", "description": "Markdown path filter"},
			"targetSpace":       map[string]any{"type": "string", "description": "Destination Space"},
			"query":             map[string]any{"type": "string", "description": "Topic filter (for paste_packet)"},
			"minEpoch":          map[string]any{"type": "integer"},
			"maxEpoch":          map[string]any{"type": "integer"},
			"dryRun":            map[string]any{"type": "boolean"},
			"offerId":           map[string]any{"type": "string", "description": "Market OfferID or bounty WantID"},
			"priceSats":         map[string]any{"type": "integer", "description": "Market price or bounty reward in sats (0 for free drop)"},
			"productKind":       map[string]any{"type": "string", "description": "memory_packet|keyring_pass (publish) or post|fulfill (bounty)"},
		},
	}
}

// CompactILangToolSchema returns the compact MCP JSON schema for `ilang`.
func CompactILangToolSchema() map[string]any {
	return map[string]any{
		"type":     "object",
		"required": []string{"action"},
		"properties": map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"manifest", "runtime", "full", "validate", "lookup", "soul", "source_book", "fv5", "confirm_exclude"}},
			"text":       map[string]any{"type": "string"},
			"query":      map[string]any{"type": "string"},
			"space":      map[string]any{"type": "string"},
			"branch":     map[string]any{"type": "string"},
			"strict":     map[string]any{"type": "boolean"},
			"limit":      map[string]any{"type": "integer"},
			"autoAnchor": map[string]any{"type": "boolean"},
			"vector":     map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number"}},
		},
	}
}
