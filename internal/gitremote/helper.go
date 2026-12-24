package gitremote

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

// Run executes the standard Git remote-helper protocol (`capabilities`, `list`, `import`, `export`)
// over stdin/stdout so `git push nektar main` and `git clone nektar://<space>` work natively even
// when `Mem-Forever` sets `core.hooksPath = engine/no-hooks`.
func Run(
	ctx context.Context,
	app *service.App,
	remoteName, remoteURL string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) error {
	target, err := ParseRemoteURL(remoteURL)
	if err != nil {
		return err
	}
	if strings.TrimSpace(remoteName) == "" {
		remoteName = "nektar"
	}
	r := bufio.NewReader(stdin)
	for {
		line, rErr := r.ReadString('\n')
		if rErr != nil && !errors.Is(rErr, io.EOF) {
			return rErr
		}
		cmd := strings.TrimRight(line, "\r\n")
		if cmd == "" {
			if errors.Is(rErr, io.EOF) {
				return nil
			}
			continue
		}
		switch {
		case cmd == "capabilities":
			_, _ = fmt.Fprintf(stdout, "import\nexport\nrefspec refs/heads/*:refs/nektar/%s/*\n\n", remoteName)
		case cmd == "list" || cmd == "list for-push":
			if err := handleList(ctx, app, target, stdout); err != nil {
				return err
			}
		case strings.HasPrefix(cmd, "option "):
			_, _ = fmt.Fprint(stdout, "unsupported\n")
		case strings.HasPrefix(cmd, "import "):
			var refs []string
			refs = append(refs, strings.TrimSpace(strings.TrimPrefix(cmd, "import ")))
			for {
				next, nErr := r.ReadString('\n')
				if nErr != nil && !errors.Is(nErr, io.EOF) {
					return nErr
				}
				t := strings.TrimRight(next, "\r\n")
				if t == "" {
					break
				}
				if after, ok := strings.CutPrefix(t, "import "); ok {
					refs = append(refs, strings.TrimSpace(after))
				}
				if errors.Is(nErr, io.EOF) {
					break
				}
			}
			if err := handleImport(ctx, app, target, remoteName, refs, stdout); err != nil {
				return err
			}
		case cmd == "export":
			if err := handleExport(ctx, app, target, r, stdout, stderr); err != nil {
				return err
			}
		default:
			_, _ = fmt.Fprintf(stderr, "git-remote-nektar: ignoring unknown command %q\n", cmd)
		}
		if errors.Is(rErr, io.EOF) {
			return nil
		}
	}
}

func handleList(ctx context.Context, app *service.App, target *RemoteTarget, stdout io.Writer) error {
	if target.HubURL != "" || target.ChirpRootHex != "" || strings.TrimSpace(os.Getenv("NEKTAR_HUB_URLS")) != "" || strings.TrimSpace(os.Getenv("NEKTAR_CLONE_CHIRP_ROOT")) != "" {
		if err := syncSpaceFromHub(ctx, app, target); err != nil {
			if target.ChirpRootHex != "" || strings.TrimSpace(os.Getenv("NEKTAR_CLONE_CHIRP_ROOT")) != "" {
				return err
			}
			_, _ = fmt.Fprintf(os.Stderr, "git-remote-nektar: warn: hub sync skipped: %v\n", err)
		}
	}
	branches := listSpaceBranches(ctx, app, target.Space)
	hasMain := false
	for _, br := range branches {
		if br == "main" {
			hasMain = true
		}
		_, _ = fmt.Fprintf(stdout, "? refs/heads/%s\n", br)
	}
	if hasMain {
		_, _ = fmt.Fprint(stdout, "@refs/heads/main HEAD\n")
	} else if len(branches) > 0 {
		_, _ = fmt.Fprintf(stdout, "@refs/heads/%s HEAD\n", branches[0])
	}
	_, _ = fmt.Fprint(stdout, "\n")
	return nil
}

func listSpaceBranches(ctx context.Context, app *service.App, space string) []string {
	branchSet := make(map[string]bool)
	if repos, err := app.Engine.ListRepos(ctx); err == nil {
		for _, rep := range repos {
			if strings.EqualFold(rep.Repo, space) {
				for _, b := range rep.Branches {
					if strings.TrimSpace(b) != "" {
						branchSet[b] = true
					}
				}
			}
		}
	}
	if len(branchSet) == 0 {
		if recs, err := app.Engine.Recall(ctx, memengine.RecallInput{
			Shard:                space,
			Branch:               "main",
			Limit:                1,
			AllowUnanchoredDraft: true,
			Principal:            memengine.OwnerPrincipal(),
		}); err == nil && len(recs) > 0 {
			branchSet["main"] = true
		}
	}
	out := make([]string, 0, len(branchSet))
	for b := range branchSet {
		out = append(out, b)
	}
	sort.Strings(out)
	return out
}

func handleImport(ctx context.Context, app *service.App, target *RemoteTarget, remoteName string, refs []string, stdout io.Writer) error {
	_, _ = fmt.Fprint(stdout, "feature done\n")
	markID := 1
	for _, ref := range refs {
		branch := strings.TrimPrefix(ref, "refs/heads/")
		if branch == ref {
			branch = "main"
		}
		files, err := collectShareableFilesForBranch(ctx, app, target.Space, branch, false)
		if err != nil {
			return err
		}
		targetRef := fmt.Sprintf("refs/nektar/%s/%s", remoteName, branch)
		msg := fmt.Sprintf("nektar-memory: import %s/%s\n", target.Space, branch)
		nowUnix := time.Now().Unix()
		_, _ = fmt.Fprintf(stdout, "commit %s\n", targetRef)
		_, _ = fmt.Fprintf(stdout, "mark :%d\n", markID)
		markID++
		_, _ = fmt.Fprintf(stdout, "committer Nektar Memory <nektar@local> %d +0000\n", nowUnix)
		_, _ = fmt.Fprintf(stdout, "data %d\n%s", len(msg), msg)
		_, _ = fmt.Fprint(stdout, "deleteall\n")

		paths := make([]string, 0, len(files))
		for p := range files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
			body := files[p]
			_, _ = fmt.Fprintf(stdout, "M 100644 inline %s\n", quoteFastImportPath(p))
			_, _ = fmt.Fprintf(stdout, "data %d\n", len(body))
			_, _ = stdout.Write(body)
			_, _ = fmt.Fprint(stdout, "\n")
		}
		_, _ = fmt.Fprint(stdout, "\n")
	}
	_, _ = fmt.Fprint(stdout, "done\n")
	return nil
}

func collectShareableFilesForBranch(ctx context.Context, app *service.App, space, branch string, publicOnly bool) (map[string][]byte, error) {
	recalled, err := app.Engine.Recall(ctx, memengine.RecallInput{
		Shard:                space,
		Branch:               branch,
		Limit:                4096,
		AllowUnanchoredDraft: true,
		Principal:            memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	deletedPaths, dErr := loadGitRemoteDeletedPaths(app.DB, space, branch)
	if dErr != nil {
		return nil, fmt.Errorf("gitremote: load deleted paths: %w", dErr)
	}
	latestByPath := make(map[string]memengine.RecalledFragment)
	for _, r := range recalled {
		// Strictly withhold Locked Vault notes (Level >= 80, including log/** and siphoned [!LOCK] secrets).
		if r.Level >= memengine.LockedNoteLevel {
			continue
		}
		// Public Hub archive replication MUST ONLY disclose Public (Zone 0) fragments — never private Working Memory!
		if publicOnly && (r.Level != 0 || !r.Public) {
			continue
		}
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(r.Path)), "./")
		if p == "" {
			p = fmt.Sprintf("fragments/%06d", r.Seq)
		}
		if deletedPaths[p] {
			continue
		}
		if prev, ok := latestByPath[p]; !ok || r.Seq > prev.Seq {
			latestByPath[p] = r
		}
	}
	out := make(map[string][]byte, len(latestByPath))
	for p, frag := range latestByPath {
		out[p] = []byte(frag.Text)
	}
	return out, nil
}

func collectShareableFragmentMeta(ctx context.Context, app *service.App, space, branch string, publicOnly bool) (map[string]gitRemoteFragmentMeta, error) {
	recalled, err := app.Engine.Recall(ctx, memengine.RecallInput{
		Shard: space, Branch: branch, Limit: 4096, AllowUnanchoredDraft: true, Principal: memengine.OwnerPrincipal(),
	})
	if err != nil {
		return nil, err
	}
	out := make(map[string]gitRemoteFragmentMeta, len(recalled))
	for _, r := range recalled {
		if r.Level >= memengine.LockedNoteLevel || (publicOnly && (r.Level != 0 || !r.Public)) {
			continue
		}
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(r.Path)), "./")
		if p == "" {
			p = fmt.Sprintf("fragments/%06d", r.Seq)
		}
		if prev, ok := out[p]; ok && r.Seq <= prev.Seq {
			continue
		}
		meta := gitRemoteFragmentMeta{
			Key: p, Path: r.Path, Seq: r.Seq, HDP: r.HDP, Leaf: r.Leaf,
			Level: r.Level, Public: r.Public, Class: r.Class,
			CommitHash: r.CommitHash, TransitionHash: r.TransitionHash, AnchorTxID: r.AnchorTxID,
			Epoch: r.LatticeEpoch,
		}
		if app.DB != nil {
			if rec, gErr := app.DB.GetFragment(space, r.Seq); gErr == nil {
				if prov, pErr := core.ParseProvenance(rec.Provenance); pErr == nil {
					meta.Refines = prov.Refines
				}
			}
		}
		out[p] = meta
	}
	return out, nil
}

type exportedCommit struct {
	ref     string
	msg     string
	files   map[string][]byte
	deleted []string
}

func handleExport(ctx context.Context, app *service.App, target *RemoteTarget, r *bufio.Reader, stdout, stderr io.Writer) error {
	blobs := make(map[string][]byte)
	var commits []exportedCommit
	var cur *exportedCommit
	inBlob := false
	blobMark := ""

	flushCur := func() {
		if cur != nil {
			commits = append(commits, *cur)
			cur = nil
		}
	}

	for {
		line, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "done" {
			flushCur()
			break
		}
		switch {
		case trimmed == "":
			if errors.Is(err, io.EOF) {
				flushCur()
				break
			}
			continue
		case trimmed == "blob":
			flushCur()
			inBlob = true
			blobMark = ""
		case strings.HasPrefix(trimmed, "mark :"):
			m := strings.TrimPrefix(trimmed, "mark ")
			if inBlob {
				blobMark = m
			}
		case strings.HasPrefix(trimmed, "data "):
			const maxFastExportBlobBytes = 32 << 20 // 32 MiB cap preventing OOM DoS
			nStr := strings.TrimSpace(strings.TrimPrefix(trimmed, "data "))
			n, pErr := strconv.Atoi(nStr)
			if pErr != nil || n < 0 || n > maxFastExportBlobBytes {
				return fmt.Errorf("gitremote: invalid or oversized fast-export data length %q (max %d)", nStr, maxFastExportBlobBytes)
			}
			buf := make([]byte, n)
			if _, rErr := io.ReadFull(r, buf); rErr != nil {
				return fmt.Errorf("gitremote: read fast-export data (%d bytes): %w", n, rErr)
			}
			if inBlob {
				if blobMark != "" {
					blobs[blobMark] = buf
				}
				inBlob = false
			} else if cur != nil && cur.msg == "" {
				cur.msg = string(buf)
			}
		case strings.HasPrefix(trimmed, "commit "):
			flushCur()
			inBlob = false
			cur = &exportedCommit{
				ref:   strings.TrimSpace(strings.TrimPrefix(trimmed, "commit ")),
				files: make(map[string][]byte),
			}
		case strings.HasPrefix(trimmed, "M ") && cur != nil:
			// Format: M <mode> <dataref> <path>
			rest := strings.TrimPrefix(trimmed, "M ")
			_, afterMode, ok1 := strings.Cut(rest, " ")
			if !ok1 {
				continue
			}
			dataRef, rawPath, ok2 := strings.Cut(afterMode, " ")
			if !ok2 {
				continue
			}
			filePath := unquoteFastExportPath(rawPath)
			if dataRef == "inline" {
				const maxFastExportBlobBytes = 32 << 20 // 32 MiB cap preventing OOM DoS
				dl, dErr := r.ReadString('\n')
				if dErr != nil {
					return dErr
				}
				dTrim := strings.TrimRight(dl, "\r\n")
				nStr := strings.TrimSpace(strings.TrimPrefix(dTrim, "data "))
				n, pErr := strconv.Atoi(nStr)
				if pErr != nil || n < 0 || n > maxFastExportBlobBytes {
					return fmt.Errorf("gitremote: invalid or oversized inline fast-export data length %q (max %d)", nStr, maxFastExportBlobBytes)
				}
				buf := make([]byte, n)
				if _, rErr := io.ReadFull(r, buf); rErr != nil {
					return rErr
				}
				cur.files[filePath] = buf
			} else if b, ok := blobs[dataRef]; ok {
				cur.files[filePath] = b
			}
		case strings.HasPrefix(trimmed, "D ") && cur != nil:
			filePath := unquoteFastExportPath(strings.TrimPrefix(trimmed, "D "))
			cur.deleted = append(cur.deleted, filePath)
		case strings.HasPrefix(trimmed, "reset ") || strings.HasPrefix(trimmed, "feature ") ||
			strings.HasPrefix(trimmed, "author ") || strings.HasPrefix(trimmed, "committer ") ||
			strings.HasPrefix(trimmed, "from ") || strings.HasPrefix(trimmed, "merge ") ||
			trimmed == "deleteall":
			// Valid fast-export metadata lines handled cleanly.
		}
		if errors.Is(err, io.EOF) {
			flushCur()
			break
		}
	}

	// Merge commits per target ref in chronological order and ingest atomically.
	byRef := make(map[string]*exportedCommit)
	delByRef := make(map[string]map[string]bool)
	var refOrder []string
	for _, c := range commits {
		agg, exists := byRef[c.ref]
		if !exists {
			agg = &exportedCommit{ref: c.ref, files: make(map[string][]byte)}
			byRef[c.ref] = agg
			delByRef[c.ref] = make(map[string]bool)
			refOrder = append(refOrder, c.ref)
		}
		if c.msg != "" {
			agg.msg = c.msg
		}
		for k, v := range c.files {
			agg.files[k] = v
			delete(delByRef[c.ref], k)
		}
		for _, dp := range c.deleted {
			delete(agg.files, dp)
			delByRef[c.ref][dp] = true
		}
	}
	for _, ref := range refOrder {
		for dp := range delByRef[ref] {
			byRef[ref].deleted = append(byRef[ref].deleted, dp)
		}
		sort.Strings(byRef[ref].deleted)
	}

	for _, ref := range refOrder {
		agg := byRef[ref]
		branch := strings.TrimPrefix(ref, "refs/heads/")
		if branch == ref {
			branch = "main"
		}
		rep, err := IngestPushedTree(ctx, app, target, branch, agg.msg, agg.files, agg.deleted)
		if err != nil {
			cleanErr := strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\r", " "), "\n", " ")
			_, _ = fmt.Fprintf(stdout, "error %s %s\n", ref, cleanErr)
			continue
		}
		_, _ = fmt.Fprintf(stderr, "nektar-memory: sealed %d file(s) (%d [!LOCK] Locked Vault, %d logs Locked Vault) into %s/%s",
			rep.FilesCommitted, rep.LockedSiphoned, rep.LogsStreamed, rep.Space, rep.Branch)
		if rep.HandoffReceipt != "" {
			_, _ = fmt.Fprintf(stderr, " [handoff receipt: %s]", rep.HandoffReceipt)
		}
		if rep.ChirpRootHex != "" {
			_, _ = fmt.Fprintf(stderr, " [chirp: %s]", rep.ChirpRootHex)
		}
		_, _ = fmt.Fprint(stderr, "\n")
		_, _ = fmt.Fprintf(stdout, "ok %s\n", ref)
	}
	_, _ = fmt.Fprint(stdout, "\n")
	return nil
}

func unquoteFastExportPath(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if uq, err := strconv.Unquote(s); err == nil {
			return uq
		}
	}
	return s
}

func quoteFastImportPath(p string) string {
	if strings.ContainsAny(p, " \t\"\n\\") {
		return strconv.Quote(p)
	}
	return p
}
