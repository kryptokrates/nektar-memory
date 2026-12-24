package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/bstack"
	"github.com/kryptokrates/nektar-core/core"
	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/doors"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

func mayContainInlineLockMarkup(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "[!lock") ||
		strings.Contains(low, "[!only") ||
		strings.Contains(low, "[only-me]") ||
		strings.Contains(low, "[only_me]") ||
		strings.Contains(low, "nektar:lock") ||
		strings.Contains(low, "nektar:only") ||
		strings.Contains(low, "[lock]")
}

type inlineLockRef struct {
	seq      int64
	hdp      string
	leaf     string
	eh16     string
	syntax   string
	lockPath string
}

func (a *App) commitInlineRememberLocks(
	ctx context.Context,
	in *memengine.RememberInput,
	sh materialize.ShatteredDoc,
) ([]inlineLockRef, error) {
	lockInputs := make([]memengine.RememberInput, 0, len(sh.Locks))
	for _, lk := range sh.Locks {
		lockInputs = append(lockInputs, memengine.RememberInput{
			Shard:         in.Shard,
			Branch:        in.Branch,
			Path:          fmt.Sprintf("%s#__lock_%d", sh.RelPath, lk.Index),
			MediaType:     "text/plain",
			Text:          lk.SecretText,
			Source:        "remember:lock",
			Level:         materialize.LockVaultLevel,
			Class:         materialize.LockVaultClass,
			Public:        false,
			PreserveTree:  true,
			Principal:     in.Principal,
			AutoAnchor:    false,
			CommitMessage: fmt.Sprintf("remember: seal inline lock #%d (%s)", lk.Index, sh.RelPath),
		})
	}
	lockRes, err := a.Engine.RememberBatch(ctx, lockInputs)
	if err != nil {
		return nil, err
	}
	if len(lockRes) != len(sh.Locks) {
		return nil, fmt.Errorf("remember: incomplete Locked Vault inline lock commit (%d/%d)", len(lockRes), len(sh.Locks))
	}

	refs := make([]inlineLockRef, len(sh.Locks))
	for i, lk := range sh.Locks {
		r := lockRes[i]
		if r == nil || r.Seq <= 0 {
			return nil, fmt.Errorf("remember: missing Locked Vault sequence for inline lock #%d", i)
		}
		stored, gErr := a.DB.GetFragment(in.Shard, r.Seq)
		if gErr != nil || stored.Level < materialize.LockVaultLevel || len(stored.Ciphertext) == 0 {
			return nil, fmt.Errorf("remember: Locked Vault encryption check failed for %s#%d", in.Shard, r.Seq)
		}
		eh := core.ToHex(core.ComputeEH(stored.Ciphertext))
		if len(eh) > 16 {
			eh = eh[:16]
		}
		refs[i] = inlineLockRef{
			seq:      r.Seq,
			hdp:      stored.HDP,
			leaf:     stored.Leaf,
			eh16:     eh,
			syntax:   lk.Syntax,
			lockPath: fmt.Sprintf("%s#__lock_%d", sh.RelPath, lk.Index),
		}
	}
	return refs, nil
}

// siphonInlineLocksOnRemember detects inline `> [!LOCK]`, `<!-- nektar:lock -->`, and `[LOCK]...[/LOCK]`
// spans inside direct `Remember` calls (CLI, MCP, hooks), commits each secret span at CLKA Level 80,
// and replaces the plaintext secret in `in.Text` with a `{{NEKTAR_LOCK:...}}` slot reference so zero
// inline secrets ever rest at Level <= 25 or enter FTS5.
func (a *App) siphonInlineLocksOnRemember(ctx context.Context, in *memengine.RememberInput) error {
	if a == nil || a.Engine == nil || in == nil {
		return nil
	}
	if in.Level >= memengine.LockedNoteLevel || in.Text == "" || !mayContainInlineLockMarkup(in.Text) {
		return nil
	}

	virtPath := strings.TrimSpace(in.Path)
	mt := strings.TrimSpace(in.MediaType)
	if virtPath == "" {
		sum := sha256.Sum256([]byte(in.Text))
		virtPath = "fragment-" + hex.EncodeToString(sum[:6])
		if mt == "" {
			mt = "text/markdown"
		}
	}
	// Always scan using Markdown AST lock detection so > [!LOCK] and <!-- nektar:lock -->
	// cannot slip through on .txt, .log, .yaml, or extensionless files.
	detectMT := "text/markdown"
	sh := materialize.ShatterDocument(virtPath, detectMT, in.Text)
	if len(sh.Locks) == 0 {
		return nil
	}

	refs, err := a.commitInlineRememberLocks(ctx, in, sh)
	if err != nil {
		return err
	}
	a.logDefenseEvent(ctx, in.Shard, in.Source, "locked_siphon", fmt.Sprintf("sealed %d [!LOCK] block(s) into Locked Vault", len(refs)), false)

	isMD := materialize.IsMarkdownFile(virtPath, mt)
	var boundBuf, redactedBuf bytes.Buffer
	for _, sl := range sh.Slots {
		boundBuf.WriteString(materialize.BindLockTokens(sl.BodyTemplate, func(idx int) string {
			if idx < 0 || idx >= len(refs) {
				return ""
			}
			rf := refs[idx]
			return materialize.FormatLockRefToken(in.Shard, rf.seq, rf.eh16, rf.syntax, rf.lockPath)
		}))
		boundBuf.WriteString(sl.SeparatorAfter)

		redactedBuf.WriteString(materialize.BindLockTokens(sl.BodyTemplate, func(idx int) string {
			if idx < 0 || idx >= len(refs) {
				return ""
			}
			rf := refs[idx]
			return materialize.FormatRedactedPlaceholder(isMD, in.Shard, rf.seq, rf.eh16)
		}))
		redactedBuf.WriteString(sl.SeparatorAfter)
	}

	in.Text = boundBuf.String()
	// Note: DO NOT add parent -> lock(L80) RefinementRefines edges here; nektar-core's
	// Bell-LaPadula check rightly elevates any fragment that refines an L80 target to L80.
	// The Explorer discovers parent <-> lock links directly from {{NEKTAR_LOCK:space#seq:...}} tokens.
	if strings.TrimSpace(in.Path) != "" && !in.PreserveTree {
		in.TreeFileBytes = redactedBuf.Bytes()
		if in.TreeFileMediaType == "" {
			if mt != "" {
				in.TreeFileMediaType = mt
			} else {
				in.TreeFileMediaType = sh.MediaType
			}
		}
	}
	return nil
}

// harvestInlineDoorsOnRemember automatically vaults forgotten inline API keys/tokens
// outside `> [!LOCK]` blocks into `bsecret://` Secret Doors (`{{DOOR_NAME}}`) before
// Engine.Remember, FTS5 indexing, or LawBook summary sync — skipping Locked Vault (>= 80),
// handoff packets (`handoff/**`, masked on paste preview), `soul/evidence.md`, and `log/**`.
func (a *App) harvestInlineDoorsOnRemember(ctx context.Context, in *memengine.RememberInput) error {
	if a == nil || a.DB == nil || a.Port == nil || in == nil {
		return nil
	}
	if in.Level >= memengine.LockedNoteLevel || in.Text == "" {
		return nil
	}
	// Always scan fragment plaintext unconditionally (never gate Secret Door harvesting on caller Path).
	scanLabel := fmt.Sprintf("%s#%s", in.Shard, firstNonEmptyStr(in.Class, "fragment"))
	dm := doors.NewManager(a.DB, a.Port, bstack.NewGroupRegistry())
	updated, rep, err := doors.HarvestFragmentText(ctx, dm, doors.FragmentHarvestInput{
		Vault:  in.Shard,
		Domain: in.Domain,
		Label:  scanLabel,
		Text:   in.Text,
	})
	if err != nil {
		return err
	}
	if rep == nil || len(rep.Findings) == 0 {
		return nil
	}
	a.logDefenseEvent(ctx, in.Shard, in.Source, "secret_door_harvest", fmt.Sprintf("swapped %d inline key(s) into Secret Doors", len(rep.Findings)), false)
	if updated == "" || updated == in.Text {
		return nil
	}
	in.Text = updated
	if strings.TrimSpace(in.Path) == "" || in.PreserveTree {
		return nil
	}
	if len(in.TreeFileBytes) == 0 {
		in.TreeFileBytes = []byte(updated)
		return nil
	}
	treeUpdated, _, tErr := doors.HarvestFragmentText(ctx, dm, doors.FragmentHarvestInput{
		Vault:  in.Shard,
		Domain: in.Domain,
		Label:  scanLabel,
		Text:   string(in.TreeFileBytes),
		DryRun: true,
	})
	if tErr == nil && treeUpdated != "" {
		in.TreeFileBytes = []byte(treeUpdated)
	}
	return nil
}
