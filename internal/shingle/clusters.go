package shingle

import "sync"

type conceptCluster struct {
	id    string
	terms []string // lowercase stems/keywords belonging to the same concept
}

// engineeringConceptClusters maps everyday human symptom descriptions to concrete code/architecture mechanisms.
// Pure deterministic local vocabulary table — zero cloud calls, zero model weights, <50 microseconds per query.
var engineeringConceptClusters = []conceptCluster{
	{id: "billing_payments", terms: []string{"bill", "billed", "billing", "charge", "charged", "charging", "overcharge", "overcharged", "customer", "customers", "invoice", "invoices", "checkout", "payment", "payments", "stripe", "subscription", "refund", "refunds", "payout", "ledger", "price", "cents"}},
	{id: "duplicate_idempotency", terms: []string{"twice", "double", "duplicate", "duplicated", "duplicates", "duplication", "dedup", "dedupe", "deduplicate", "deduplicated", "deduplication", "idempotent", "idempotency", "repeated", "replay", "replayed", "retry", "retries", "retried", "webhook", "webhooks", "nonce"}},
	{id: "deadlock_contention", terms: []string{"hang", "hanging", "hung", "freeze", "freezing", "frozen", "stuck", "unresponsive", "deadlock", "deadlocked", "mutex", "rwmutex", "contention", "busy", "sqlite_busy", "wal", "starvation", "blocking"}},
	{id: "crash_panic_nil", terms: []string{"crash", "crashed", "crashing", "crashes", "segfault", "sigsegv", "abort", "panic", "panics", "panicked", "nil", "null", "nullptr", "undefined", "dereference", "recover", "stacktrace", "indexerror", "typeerror"}},
	{id: "memory_leak_oom", terms: []string{"oom", "killed", "ram", "bloat", "bloated", "growing", "exhausted", "leak", "leaking", "leaked", "memory", "heap", "alloc", "allocation", "goroutine", "goroutines", "gc", "buffer", "unclosed", "pprof"}},
	{id: "race_flaky_concurrency", terms: []string{"flaky", "intermittent", "random", "randomly", "sometimes", "nondeterministic", "heisenbug", "race", "racing", "concurrent", "concurrency", "atomic", "channel", "goroutine", "sync", "waitgroup", "order", "ordering"}},
	{id: "auth_session_401_403", terms: []string{"login", "logout", "logged", "signin", "signout", "kicked", "unauthorized", "forbidden", "401", "403", "denied", "permission", "permissions", "auth", "authentication", "authorize", "jwt", "token", "bearer", "cookie", "cookies", "session", "cors", "samesite", "csrf", "oauth", "rbac", "principal"}},
	{id: "latency_slow_query", terms: []string{"slow", "slower", "sluggish", "lag", "lagging", "bottleneck", "spike", "latency", "p95", "p99", "index", "indexed", "query", "n+1", "cache", "cached", "batch", "pool", "optimize", "optimization", "benchmark", "fts5", "scan"}},
	{id: "network_timeout_tls", terms: []string{"unreachable", "offline", "dropped", "reset", "refused", "econnrefused", "502", "503", "504", "timeout", "timed", "deadline", "dial", "socket", "tls", "certificate", "cert", "dns", "proxy", "keepalive", "backoff"}},
	{id: "ratelimit_throttle", terms: []string{"throttled", "throttle", "throttling", "quota", "429", "burst", "flood", "spam", "ratelimit", "limiter", "backoff", "jitter", "bucket", "circuit", "breaker"}},
	{id: "secret_privacy_redaction", terms: []string{"exposed", "leaked", "leakage", "password", "apikey", "credential", "credentials", "pii", "secret", "secrets", "scrub", "scrubbed", "redact", "redacted", "redaction", "vault", "encrypt", "encrypted", "clka", "door", "doors", "dotenv", "env"}},
	{id: "shell_injection_bypass", terms: []string{"bypass", "bypassed", "injection", "escape", "escaped", "rce", "exploit", "obfuscate", "obfuscated", "sanitize", "canonical", "canonicalize", "ast", "shell", "shellcanon", "gate", "forbid", "policy", "guardrail", "subshell", "eval"}},
	{id: "ssrf_loopback_origin", terms: []string{"ssrf", "cross-site", "cross-origin", "loopback", "localhost", "safehttp", "allowlist", "cidr"}},
	{id: "git_branch_force_history", terms: []string{"overwritten", "diverged", "conflict", "conflicts", "rewritten", "git", "rebase", "merge", "branch", "refspec", "commit", "worktree"}},
	{id: "database_schema_migration", terms: []string{"constraint", "corrupt", "migration", "migrate", "schema", "sqlite", "postgres", "transaction", "upsert", "backfill"}},
	{id: "encoding_json_unicode", terms: []string{"garbled", "mojibake", "malformed", "truncated", "truncation", "utf8", "unicode", "bom", "base64", "marshal", "unmarshal", "cbor"}},
	{id: "path_windows_symlink", terms: []string{"windows", "backslash", "enoent", "eperm", "sandbox", "filepath", "slash", "symlink", "symlinks", "acl", "chmod", "crlf", "tempdir"}},
	{id: "timezone_clock_expiry", terms: []string{"expired", "expiry", "dst", "drift", "stale", "timezone", "utc", "unix", "epoch", "ttl", "clock", "skew", "timestamp"}},
	{id: "crypto_proof_signature", terms: []string{"tamper", "tampered", "forgery", "unverified", "signature", "secp256k1", "ecdsa", "merkle", "sha256", "receipt", "anchor"}},
	{id: "ci_pr_review_workflow", terms: []string{"reviewer", "teammate", "github", "workflow", "ci"}},
}

// everydayAssistantConceptClusters extends the deterministic concept vocabulary beyond software engineering
// so 24/7 personal assistants (Hermes, OpenClaw) and Obsidian vaults recall paraphrased everyday memories.
var everydayAssistantConceptClusters = []conceptCluster{
	{
		id: "personal_preferences_habits",
		terms: []string{
			"prefer", "prefers", "preference", "preferences", "dislike", "dislikes", "hate", "hates",
			"habit", "habits", "routine", "routines", "always", "never", "default", "defaults",
			"favorite", "favourite", "convention", "conventions", "rule", "petpeeve", "style",
		},
	},
	{
		id: "architecture_product_decisions",
		terms: []string{
			"decide", "decided", "decision", "decisions", "adr", "tradeoff", "tradeoffs", "rationale",
			"why", "chose", "chosen", "choose", "reject", "rejected", "direction", "roadmap", "thesis",
			"strategy", "strategic", "pivot", "pivoted", "scope", "non-goal", "nongoal",
		},
	},
	{
		id: "people_roles_ownership",
		terms: []string{
			"who", "owner", "owns", "ownership", "lead", "leads", "contact", "contacts", "stakeholder",
			"stakeholders", "partner", "partners", "teammate", "colleague", "manager", "founder",
			"responsible", "point-of-contact", "poc", "maintainer", "onboard", "role", "roles",
		},
	},
	{
		id: "schedule_deadlines_milestones",
		terms: []string{
			"when", "deadline", "deadlines", "due", "milestone", "milestones", "launch", "ship",
			"release", "meeting", "meetings", "standup", "sync", "calendar", "agenda", "quarter",
			"sprint", "weekly", "monthly", "tomorrow", "schedule", "scheduled", "timeline",
		},
	},
	{
		id: "writing_tone_communication",
		terms: []string{
			"tone", "voice", "concise", "brief", "blunt", "prose", "draft", "drafting", "copy",
			"copywriting", "headline", "tagline", "pitch", "email", "emails", "reply", "newsletter",
			"blog", "article", "summary", "wording", "jargon", "plain",
		},
	},
	{
		id: "finance_pricing_subscriptions",
		terms: []string{
			"budget", "budgets", "cost", "costs", "pricing", "tier", "tiers", "plan", "plans",
			"renewal", "renew", "expense", "expenses", "tax", "taxes", "vat", "vendor", "vendors",
			"contract", "contracts", "salary", "payroll", "runway", "revenue", "arr",
		},
	},
	{
		id: "travel_locale_logistics",
		terms: []string{
			"flight", "flights", "hotel", "hotels", "trip", "travel", "traveling", "passport",
			"visa", "airport", "train", "seat", "aisle", "window", "currency", "locale", "language",
			"city", "country", "office", "remote", "address", "shipping",
		},
	},
	{
		id: "ops_incident_runbooks",
		terms: []string{
			"outage", "incident", "incidents", "postmortem", "sev1", "sev2", "rollback", "failover",
			"oncall", "pager", "alert", "alerts", "backup", "backups", "restore", "recovery",
			"disaster", "checklist", "playbook", "runbook", "drill", "hotswap",
		},
	},
	{
		id: "research_papers_evals",
		terms: []string{
			"paper", "papers", "arxiv", "study", "studies", "literature", "citation", "citations",
			"dataset", "datasets", "corpus", "hypothesis", "finding", "findings", "experiment",
			"experiments", "eval", "evals", "evaluation", "metric", "metrics", "mrr", "recall",
		},
	},
	{
		id: "device_environment_setup",
		terms: []string{
			"laptop", "desktop", "workstation", "mac", "macos", "linux", "ubuntu", "powershell",
			"bash", "zsh", "terminal", "shell", "editor", "ide", "cursor", "claude", "codex",
			"hermes", "openclaw", "obsidian", "plugin", "dotfiles", "font", "theme",
		},
	},
	{
		id: "customer_feedback_ux",
		terms: []string{
			"feedback", "complaint", "complaints", "request", "requests", "churn", "onboarding",
			"friction", "confusing", "confused", "ux", "usability", "landing", "website",
			"conversion", "user", "users", "interview", "pain", "ticket",
		},
	},
	{
		id: "security_compliance_governance",
		terms: []string{
			"audit", "auditor", "gdpr", "soc2", "hipaa", "compliance", "retention", "revoke",
			"revoked", "revocation", "rotate", "rotation", "attestation", "custody", "boundary",
			"quarantine", "poison", "poisoning", "exfiltration", "glass-wall",
		},
	},
}

var (
	clustersOnce         sync.Once
	allConceptClusters   []conceptCluster
	termToClusterIndices map[string][]int
)

func ensureClusters() {
	clustersOnce.Do(func() {
		allConceptClusters = make([]conceptCluster, 0, len(engineeringConceptClusters)+len(everydayAssistantConceptClusters))
		allConceptClusters = append(allConceptClusters, engineeringConceptClusters...)
		allConceptClusters = append(allConceptClusters, everydayAssistantConceptClusters...)
		termToClusterIndices = make(map[string][]int, 384)
		for ci, cl := range allConceptClusters {
			for _, t := range cl.terms {
				stem := SimpleEnglishStem(t)
				addClusterIdx(t, ci)
				if stem != t && len(stem) >= 3 {
					addClusterIdx(stem, ci)
				}
			}
		}
	})
}

func addClusterIdx(key string, ci int) {
	existing := termToClusterIndices[key]
	for _, v := range existing {
		if v == ci {
			return
		}
	}
	termToClusterIndices[key] = append(existing, ci)
}
