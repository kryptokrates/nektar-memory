package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

type boundLockRef struct {
	seq      int64
	hdp      string
	leaf     string
	eh16     string
	syntax   string
	lockPath string
}

func isGeneratedReadOnlyIndex(normPath, text string) bool {
	base := strings.ToLower(normPath)
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	switch base {
	case "memory.md":
		return strings.Contains(text, `nektar_role: "moc"`) ||
			strings.Contains(text, `nektar_role: moc`) ||
			strings.Contains(text, `nektar_role: 'moc'`)
	case "memory.txt":
		return strings.Contains(text, "(READ-ONLY PROJECTION)")
	case "llms.txt", "llms-full.txt":
		return strings.Contains(text, "Deterministic read-only memory export from Nektar") ||
			strings.Contains(text, "Verified Nektar Memory (Full Context)")
	default:
		return false
	}
}

// stripMaterializedProjectionWrapper removes synthetic `nektar_*` YAML frontmatter and generated
// code-drift warning callouts added by `materialize` so re-ingesting an edited folder never pollutes
// fragments with `nektar_readonly: true` or duplicates pathless free notes (`nektar_seq: N`).
func stripMaterializedProjectionWrapper(text string) (cleaned string, priorNoteSeq int64) {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return text, 0
	}
	endIdx := strings.Index(norm[4:], "\n---\n")
	if endIdx < 0 {
		return text, 0
	}
	fm := norm[4 : 4+endIdx]
	if !strings.Contains(fm, "nektar_readonly:") && !strings.Contains(fm, "nektar_space:") {
		return text, 0
	}
	hasOtherKeys := false
	for _, rawLn := range strings.Split(fm, "\n") {
		ln := strings.TrimSpace(rawLn)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.HasPrefix(ln, "nektar_seq:") {
			val := strings.TrimSpace(strings.TrimPrefix(ln, "nektar_seq:"))
			var parsed int64
			_, _ = fmt.Sscanf(val, "%d", &parsed)
			if parsed > 0 {
				priorNoteSeq = parsed
			}
			continue
		}
		if strings.HasPrefix(ln, "nektar_") {
			continue
		}
		hasOtherKeys = true
	}
	if hasOtherKeys {
		return text, priorNoteSeq
	}
	rest := strings.TrimLeft(norm[4+endIdx+5:], "\n")
	// Strip generated drift banner if present at top of body.
	if strings.HasPrefix(rest, "> [!WARNING] Code Drift Detected\n") {
		lines := strings.Split(rest, "\n")
		i := 1
		for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">") {
			i++
		}
		rest = strings.TrimLeft(strings.Join(lines[i:], "\n"), "\n")
	} else if strings.HasPrefix(rest, "> **Code Drift Detected:**") {
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = strings.TrimLeft(rest[nl+1:], "\n")
		}
	}
	return rest, priorNoteSeq
}

type shatteredItemPlan struct {
	doc          *materialize.ShatteredDoc
	treeBytes    []byte
	redactions   int
	priorNoteSeq int64
	skip         bool
}

func planShatteredScannedItem(
	normPath string,
	item ScannedItem,
	mustScrub bool,
	splitHeadings bool,
) (shatteredItemPlan, *BlockedFile) {
	if isGeneratedReadOnlyIndex(normPath, item.Text) {
		return shatteredItemPlan{skip: true}, nil
	}
	cleanText, priorNoteSeq := stripMaterializedProjectionWrapper(item.Text)
	var shattered materialize.ShatteredDoc
	if splitHeadings {
		shattered = materialize.ShatterDocument(normPath, item.MediaType, cleanText)
	} else {
		shattered = materialize.ShatterDocumentAtomic(normPath, item.MediaType, cleanText)
	}
	if len(shattered.Slots) == 0 {
		return shatteredItemPlan{skip: true}, nil
	}

	totalRedactions := 0
	if mustScrub {
		keptSlots := make([]materialize.ShatteredSlot, 0, len(shattered.Slots))
		for _, sl := range shattered.Slots {
			if strings.TrimSpace(sl.BodyTemplate) == "" {
				keptSlots = append(keptSlots, sl)
				continue
			}
			cleanBody, redCount, blk := scrubIngestText(normPath, sl.BodyTemplate)
			if blk != nil {
				return shatteredItemPlan{}, blk
			}
			sl.BodyTemplate = cleanBody
			totalRedactions += redCount
			keptSlots = append(keptSlots, sl)
		}
		shattered.Slots = keptSlots
	}

	treeBytes := item.RawBytes
	if mustScrub || item.Kind == KindStaticHTML || len(shattered.Locks) > 0 {
		treeBytes = nil
	}
	return shatteredItemPlan{doc: &shattered, treeBytes: treeBytes, redactions: totalRedactions, priorNoteSeq: priorNoteSeq}, nil
}

func (s *Service) commitLocksForShatteredDoc(
	ctx context.Context,
	req Request,
	repo, branch string,
	sh *materialize.ShatteredDoc,
	res *Result,
) ([]boundLockRef, []int64, error) {
	if sh == nil || len(sh.Locks) == 0 {
		return nil, nil, nil
	}
	lockInputs := make([]memory.RememberInput, 0, len(sh.Locks))
	for _, lk := range sh.Locks {
		lockInputs = append(lockInputs, memory.RememberInput{
			Shard:         repo,
			Branch:        branch,
			Path:          fmt.Sprintf("%s#__lock_%d", sh.RelPath, lk.Index),
			MediaType:     "text/plain",
			Text:          lk.SecretText,
			Source:        "ingest:lock",
			Level:         materialize.LockVaultLevel,
			Class:         materialize.LockVaultClass,
			Public:        false, // Locked Vault locks are never committed unencrypted/public
			PreserveTree:  true,
			Principal:     req.Principal,
			AutoAnchor:    false,
			CommitMessage: fmt.Sprintf("ingest: seal lock #%d (%s)", lk.Index, sh.RelPath),
		})
	}
	if s.beforeWrite != nil {
		for i := range lockInputs {
			if err := s.beforeWrite(ctx, &lockInputs[i]); err != nil {
				return nil, nil, err
			}
		}
	}
	lockRes, err := s.mem.RememberBatch(ctx, lockInputs)
	if err != nil {
		return nil, nil, err
	}
	if len(lockRes) != len(sh.Locks) {
		return nil, nil, errors.New("ingest: incomplete Locked Vault lock batch commit")
	}

	refs := make([]boundLockRef, len(sh.Locks))
	seqs := make([]int64, 0, len(sh.Locks))
	for i, lk := range sh.Locks {
		r := lockRes[i]
		if r == nil || r.Seq <= 0 {
			return nil, nil, errors.New("ingest: missing Locked Vault lock sequence")
		}
		stored, gErr := s.mem.DB().GetFragment(repo, r.Seq)
		if gErr != nil || stored.Level < materialize.LockVaultLevel || len(stored.Ciphertext) == 0 {
			return nil, nil, fmt.Errorf("ingest: Locked Vault encryption check failed for %s#%d", repo, r.Seq)
		}
		fullEH := core.ToHex(core.ComputeEH(stored.Ciphertext))
		eh16 := fullEH
		if len(eh16) > 16 {
			eh16 = eh16[:16]
		}
		refs[i] = boundLockRef{
			seq:      r.Seq,
			hdp:      stored.HDP,
			leaf:     stored.Leaf,
			eh16:     eh16,
			syntax:   lk.Syntax,
			lockPath: fmt.Sprintf("%s#__lock_%d", sh.RelPath, lk.Index),
		}
		seqs = append(seqs, r.Seq)
		res.SiphonedLocks++
		res.LockedSeqs = append(res.LockedSeqs, r.Seq)
		if r.CommitHash != "" {
			res.HeadCommit = r.CommitHash
		}
	}
	return refs, seqs, nil
}

func buildShatteredFileInputs(spec commitFileChunksSpec, lockRefs []boundLockRef) ([]memory.RememberInput, error) {
	sh := spec.op.shattered
	isMD := materialize.IsMarkdownFile(sh.RelPath, sh.MediaType)

	spineSlots := make([]materialize.SpineSlot, 0, len(sh.Slots))
	boundBodies := make([]string, 0, len(sh.Slots))
	var redactedTreeBuf bytes.Buffer

	for _, sl := range sh.Slots {
		bound := materialize.BindLockTokens(sl.BodyTemplate, func(idx int) string {
			if idx < 0 || idx >= len(lockRefs) {
				return ""
			}
			lr := lockRefs[idx]
			return materialize.FormatLockRefToken(spec.repo, lr.seq, lr.eh16, lr.syntax, lr.lockPath)
		})
		redactedForTree := materialize.BindLockTokens(sl.BodyTemplate, func(idx int) string {
			if idx < 0 || idx >= len(lockRefs) {
				return ""
			}
			lr := lockRefs[idx]
			return materialize.FormatRedactedPlaceholder(isMD, spec.repo, lr.seq, lr.eh16)
		})
		redactedTreeBuf.WriteString(redactedForTree)
		redactedTreeBuf.WriteString(sl.SeparatorAfter)

		spineSlots = append(spineSlots, materialize.SpineSlot{
			Key:            sl.Key,
			Path:           sl.Path,
			SeparatorAfter: sl.SeparatorAfter,
		})
		boundBodies = append(boundBodies, bound)
	}

	spineRaw, err := json.Marshal(materialize.DocumentSpine{
		Schema:       materialize.SpineSchemaV1,
		RelPath:      sh.RelPath,
		MediaType:    sh.MediaType,
		SourceSHA256: sh.SourceSHA256,
		Slots:        spineSlots,
	})
	if err != nil {
		return nil, err
	}

	treeBytes := spec.op.rawTreeBytes
	if len(treeBytes) == 0 {
		treeBytes = redactedTreeBuf.Bytes()
	}

	slotClass := materialize.DocSlotClass
	if strings.TrimSpace(spec.req.Class) != "" {
		slotClass = strings.TrimSpace(spec.req.Class)
	}

	const maxRefinesPerInput = 32
	// Keep parent fragment at its requested zone (Public/Working Memory); do not attach
	// parent -> lock(L80) RefinementRefines edges (which rightly trigger Bell-LaPadula elevation).
	// The Explorer derives parent <-> lock links directly from {{NEKTAR_LOCK:space#seq:...}} tokens.
	remRefines := append([]core.RefinementEdge(nil), spec.refines...)
	takeRefines := func() []core.RefinementEdge {
		if len(remRefines) == 0 {
			return nil
		}
		n := min(maxRefinesPerInput, len(remRefines))
		chunk := remRefines[:n]
		remRefines = remRefines[n:]
		return chunk
	}

	// Atomic Fragment Default: when SplitHeadings=false and document fits in 1 slot,
	// commit it directly as ONE immutable fragment — zero doc-spine sidecar, zero #slot_* shattering.
	if !spec.req.SplitHeadings && len(sh.Slots) == 1 {
		atomicClass := strings.TrimSpace(spec.req.Class)
		if atomicClass == "" {
			atomicClass = "note"
		}
		inputs := []memory.RememberInput{{
			Shard:             spec.repo,
			Branch:            spec.branch,
			Path:              spec.op.normPath,
			MediaType:         sh.MediaType,
			Text:              boundBodies[0] + sh.Slots[0].SeparatorAfter,
			TreeFileBytes:     treeBytes,
			TreeFileMediaType: sh.MediaType,
			PreserveTree:      spec.op.preserveTree,
			Source:            spec.op.sourceTag,
			Level:             spec.req.Level,
			Class:             atomicClass,
			Public:            spec.req.Public,
			BorgGroup:         spec.req.BorgGroup,
			Distilled:         spec.distill,
			Principal:         spec.req.Principal,
			Refines:           takeRefines(),
			AutoAnchor:        false,
			ModelIDOverride:   spec.op.modelOverride,
			CommitMessage:     fmt.Sprintf("ingest: %s", spec.op.normPath),
		}}
		for len(remRefines) > 0 {
			inputs = append(inputs, memory.RememberInput{
				Shard: spec.repo, Branch: spec.branch, Path: spec.op.normPath + "#__retract",
				MediaType: "text/plain", Text: "ingest:superseded-refs", PreserveTree: true,
				Source: spec.op.sourceTag, Level: spec.req.Level, Class: "retraction",
				Public: spec.req.Public, BorgGroup: spec.req.BorgGroup, Distilled: spec.distill,
				Principal: spec.req.Principal, Refines: takeRefines(), ModelIDOverride: spec.op.modelOverride,
				CommitMessage: fmt.Sprintf("ingest: link extra refs for %s", spec.op.normPath),
			})
		}
		return inputs, nil
	}

	inputs := make([]memory.RememberInput, 0, 1+len(sh.Slots))
	spineIn := memory.RememberInput{
		Shard:             spec.repo,
		Branch:            spec.branch,
		Path:              spec.op.normPath,
		MediaType:         "application/json",
		Text:              string(spineRaw),
		TreeFileBytes:     treeBytes,
		TreeFileMediaType: sh.MediaType,
		PreserveTree:      spec.op.preserveTree,
		Source:            spec.op.sourceTag,
		Level:             spec.req.Level,
		Class:             materialize.DocSpineClass,
		Public:            spec.req.Public,
		BorgGroup:         spec.req.BorgGroup,
		Distilled:         spec.distill,
		Principal:         spec.req.Principal,
		Refines:           takeRefines(),
		AutoAnchor:        false,
		ModelIDOverride:   spec.op.modelOverride,
		CommitMessage:     fmt.Sprintf("ingest: %s (%d slot(s))", spec.op.normPath, len(sh.Slots)),
	}
	inputs = append(inputs, spineIn)

	for idx, sl := range sh.Slots {
		inputs = append(inputs, memory.RememberInput{
			Shard:           spec.repo,
			Branch:          spec.branch,
			Path:            sl.Path,
			MediaType:       sh.MediaType,
			Text:            boundBodies[idx],
			PreserveTree:    true,
			Source:          spec.op.sourceTag,
			Level:           spec.req.Level,
			Class:           slotClass,
			Public:          spec.req.Public,
			BorgGroup:       spec.req.BorgGroup,
			Distilled:       spec.distill,
			Principal:       spec.req.Principal,
			Refines:         takeRefines(),
			AutoAnchor:      false,
			ModelIDOverride: spec.op.modelOverride,
			CommitMessage:   fmt.Sprintf("ingest: %s [%s]", spec.op.normPath, sl.Key),
		})
	}
	for len(remRefines) > 0 {
		inputs = append(inputs, memory.RememberInput{
			Shard:           spec.repo,
			Branch:          spec.branch,
			Path:            spec.op.normPath + "#__retract",
			MediaType:       "text/plain",
			Text:            "ingest:superseded-slots",
			PreserveTree:    true,
			Source:          spec.op.sourceTag,
			Level:           spec.req.Level,
			Class:           "retraction",
			Public:          spec.req.Public,
			BorgGroup:       spec.req.BorgGroup,
			Distilled:       spec.distill,
			Principal:       spec.req.Principal,
			Refines:         takeRefines(),
			AutoAnchor:      false,
			ModelIDOverride: spec.op.modelOverride,
			CommitMessage:   fmt.Sprintf("ingest: retract superseded slots for %s", spec.op.normPath),
		})
	}
	return inputs, nil
}
