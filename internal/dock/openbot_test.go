package dock

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createTestOpenBotDB(t *testing.T, dbPath string, rows []openBotMCPRow) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`CREATE TABLE projection_mcp_servers (
		mcp_server_id TEXT PRIMARY KEY,
		name TEXT,
		transport TEXT,
		enabled INTEGER,
		command TEXT,
		args_json TEXT,
		url TEXT,
		headers_json TEXT
	)`)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range rows {
		if _, err := db.Exec(
			`INSERT INTO projection_mcp_servers (mcp_server_id, name, transport, enabled, command, args_json, url, headers_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			"mcp-"+string(rune('a'+i)), r.name, r.transport, r.enabled, r.command, r.argsJSON, r.url, r.headersJSON,
		); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenBotPerAgentSkillSyncAndReadOnlyDBHealth(t *testing.T) {
	home := t.TempDir()
	agentA := filepath.Join(home, "OpenBot", "Agents", "agent-aaa")
	agentB := filepath.Join(home, "OpenBot", "Agents", "agent-bbb")
	for _, dir := range []string{agentA, agentB} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	fakeExe := filepath.Join(home, "bin", "nektar.exe")
	if err := os.MkdirAll(filepath.Dir(fakeExe), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeExe, []byte("exe"), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Apply openbot dock -> syncs global + all per-agent .agents/skills and .claude/skills.
	res := Apply(Options{Home: home, ExePath: fakeExe, LiveURL: "http://127.0.0.1:18420"}, []string{"openbot"})
	if len(res) != 1 || res[0].Error != "" || !res[0].Changed {
		t.Fatalf("unexpected openbot Apply result: %+v", res)
	}
	for _, mustExist := range []string{
		filepath.Join(home, ".agents", "skills", "nektar-memory", "SKILL.md"),
		filepath.Join(agentA, ".agents", "skills", "nektar-memory", "SKILL.md"),
		filepath.Join(agentA, ".claude", "skills", "nektar-memory", "SKILL.md"),
		filepath.Join(agentB, ".agents", "skills", "nektar-memory", "SKILL.md"),
		filepath.Join(agentB, ".claude", "skills", "nektar-memory", "SKILL.md"),
		filepath.Join(home, ".nektar", "openbot-mcp.json"),
	} {
		if !fileExists(mustExist) {
			t.Fatalf("expected OpenBot skill/snippet at %s", mustExist)
		}
	}

	// Idempotent second apply reports Changed=false.
	res2 := Apply(Options{Home: home, ExePath: fakeExe, LiveURL: "http://127.0.0.1:18420"}, []string{"openbot"})
	if len(res2) != 1 || res2[0].Changed {
		t.Fatalf("expected idempotent openbot Apply, got %+v", res2)
	}

	// 2. Disabled stale HTTP entry in openbot.db -> DetectAll reports Health="needs_repair" with actionable hint.
	dbPath := filepath.Join(home, ".openbot", "openbot.db")
	createTestOpenBotDB(t, dbPath, []openBotMCPRow{{
		name:        "nektar",
		transport:   "http",
		enabled:     0,
		url:         "http://127.0.0.1:22244/mcp",
		headersJSON: "[]",
	}})
	checkPathFalse := false
	statusDisabled := DetectAllWithOptions(DetectOptions{Home: home, ExpectedExe: fakeExe, CheckPath: &checkPathFalse})
	var ob ClientStatus
	for _, c := range statusDisabled {
		if c.ID == "openbot" {
			ob = c
			break
		}
	}
	if ob.Docked || ob.Health != "needs_repair" || len(ob.Issues) == 0 || !strings.Contains(ob.Issues[0], "disabled") {
		t.Fatalf("expected openbot needs_repair for disabled stale MCP, got %+v", ob)
	}

	// 3. Enabled stdio entry in openbot.db -> DetectAll reports Docked=true, Health="configured", 0 issues.
	_ = os.Remove(dbPath)
	createTestOpenBotDB(t, dbPath, []openBotMCPRow{{
		name:      "nektar",
		transport: "stdio",
		enabled:   1,
		command:   fakeExe,
		argsJSON:  `["mcp"]`,
	}})
	statusLive := DetectAllWithOptions(DetectOptions{Home: home, ExpectedExe: fakeExe, CheckPath: &checkPathFalse})
	for _, c := range statusLive {
		if c.ID == "openbot" {
			ob = c
			break
		}
	}
	if !ob.Docked || ob.Health != "configured" || len(ob.Issues) != 0 {
		t.Fatalf("expected openbot Docked=true Health=configured for enabled stdio MCP, got %+v", ob)
	}
}
