package memindex

// everydayAssistantConceptClusters extends Nektar's zero-weight, <50µs deterministic concept
// vocabulary beyond software engineering so 24/7 personal assistants (Hermes, OpenClaw) and
// Obsidian vaults recall paraphrased everyday memories (preferences, decisions, people,
// schedules, writing tone, finance, travel, ops playbooks, research, and device setups).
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

func init() {
	baseOffset := len(engineeringConceptClusters)
	engineeringConceptClusters = append(engineeringConceptClusters, everydayAssistantConceptClusters...)
	for i, cl := range everydayAssistantConceptClusters {
		ci := baseOffset + i
		for _, t := range cl.terms {
			stem := simpleEnglishStem(t)
			addClusterIdx(t, ci)
			if stem != t && len(stem) >= 3 {
				addClusterIdx(stem, ci)
			}
		}
	}
}
