package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/kryptokrates/nektar-core/core"
	policy "github.com/kryptokrates/nektar-core/guard"
	memory "github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-core/memrepo"
	"github.com/kryptokrates/nektar-core/store"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
)

type ingestedFileState struct {
	SourceSHA256  string  `json:"sourceSha256"`
	FragmentSeqs  []int64 `json:"fragmentSeqs,omitempty"`
	PendingRich   bool    `json:"pendingRich,omitempty"`
	TreeCommitted bool    `json:"treeCommitted,omitempty"`
}

type plannedFileOp struct {
	normPath      string
	absPath       string
	sourceURI     string
	mediaType     string
	size          int64
	sourceSHA256  string
	isRichPending bool
	richReason    string
	storeRawTree  bool
	preserveTree  bool
	rawTreeBytes  []byte
	shattered     *materialize.ShatteredDoc
	redactions    int
	priorNoteSeq  int64
	modelOverride string
	sourceTag     string
}

// prepareIngestPlan validates, diffs, scrubs (fail-closed before any DB write), and chunks all inputs.
func prepareIngestPlan(
	req Request,
	scanned []ScannedItem,
	stateMap map[string]ingestedFileState,
	mustScrub bool,
) ([]plannedFileOp, []BlockedFile) {
	var ops []plannedFileOp
	var blocked []BlockedFile

	for _, item := range scanned {
		op, blk, skip := planScannedItem(req, item, stateMap, mustScrub)
		if blk != nil {
			blocked = append(blocked, *blk)
			continue
		}
		if skip {
			continue
		}
		ops = append(ops, op)
	}

	for _, doc := range req.ExtractedDocs {
		op, blk, skip := planExtractedDoc(req, doc, stateMap, mustScrub)
		if blk != nil {
			blocked = append(blocked, *blk)
			continue
		}
		if skip {
			continue
		}
		ops = append(ops, op)
	}
	return ops, blocked
}

func planScannedItem(
	req Request,
	item ScannedItem,
	stateMap map[string]ingestedFileState,
	mustScrub bool,
) (plannedFileOp, *BlockedFile, bool) {
	normPath, err := memrepo.NormalizePath(item.RelPath)
	if err != nil {
		return plannedFileOp{}, nil, true
	}
	prev, hasPrev := stateMap[normPath]
	if hasPrev && prev.SourceSHA256 == item.ContentSHA256 && !prev.PendingRich {
		return plannedFileOp{normPath: normPath, sourceSHA256: item.ContentSHA256}, nil, false // marked unchanged during execution
	}

	if item.Kind == KindRichBinary {
		storeRaw := !req.Public || req.IncludeRaw
		return plannedFileOp{
			normPath:      normPath,
			absPath:       item.AbsPath,
			sourceURI:     item.SourceURI,
			mediaType:     item.MediaType,
			size:          item.Size,
			sourceSHA256:  item.ContentSHA256,
			isRichPending: true,
			richReason:    item.RichReason,
			storeRawTree:  storeRaw,
			rawTreeBytes:  item.RawBytes,
			sourceTag:     "ingest:raw:" + shortSHA(item.ContentSHA256),
		}, nil, false
	}

	shPlan, blk := planShatteredScannedItem(normPath, item, mustScrub, req.SplitHeadings)
	if blk != nil {
		return plannedFileOp{}, blk, false
	}
	if shPlan.skip || shPlan.doc == nil {
		return plannedFileOp{}, nil, true
	}
	return plannedFileOp{
		normPath:     normPath,
		sourceURI:    item.SourceURI,
		mediaType:    shPlan.doc.MediaType,
		size:         item.Size,
		sourceSHA256: item.ContentSHA256,
		rawTreeBytes: shPlan.treeBytes,
		shattered:    shPlan.doc,
		redactions:   shPlan.redactions,
		priorNoteSeq: shPlan.priorNoteSeq,
		sourceTag:    "ingest:utf8:" + shortSHA(item.ContentSHA256),
	}, nil, false
}

func planExtractedDoc(
	req Request,
	doc ExtractedDoc,
	stateMap map[string]ingestedFileState,
	mustScrub bool,
) (plannedFileOp, *BlockedFile, bool) {
	normPath, err := memrepo.NormalizePath(doc.Path)
	if err != nil || strings.TrimSpace(doc.Markdown) == "" {
		return plannedFileOp{}, nil, true
	}
	if isGeneratedReadOnlyIndex(normPath, doc.Markdown) {
		return plannedFileOp{}, nil, true
	}
	prev := stateMap[normPath]
	srcSHA := strings.ToLower(strings.TrimSpace(doc.SourceSHA256))
	if srcSHA == "" {
		srcSHA = prev.SourceSHA256
	}
	if srcSHA == "" {
		sum := sha256.Sum256([]byte(doc.Markdown))
		srcSHA = hex.EncodeToString(sum[:])
	}

	md, priorNoteSeq := stripMaterializedProjectionWrapper(doc.Markdown)
	if doc.Title != "" && !strings.HasPrefix(strings.TrimSpace(md), "# ") {
		md = "# " + strings.TrimSpace(doc.Title) + "\n\n" + md
	}
	totalRedactions := 0
	if mustScrub {
		cleanMD, redCount, blk := scrubIngestText(normPath, md)
		if blk != nil {
			return plannedFileOp{}, blk, false
		}
		if cleanMD == "" {
			return plannedFileOp{}, nil, true
		}
		md = cleanMD
		totalRedactions += redCount
	}

	mt := strings.TrimSpace(doc.MediaType)
	if mt == "" {
		mt = "text/markdown"
	}
	var shattered materialize.ShatteredDoc
	if req.SplitHeadings {
		shattered = materialize.ShatterDocument(normPath, "text/markdown", md)
	} else {
		shattered = materialize.ShatterDocumentAtomic(normPath, "text/markdown", md)
	}
	if len(shattered.Slots) == 0 {
		return plannedFileOp{}, nil, true
	}

	preserveExistingRawBlob := prev.TreeCommitted && (!req.Public || req.IncludeRaw)
	var treeBytes []byte
	if !preserveExistingRawBlob && !mustScrub && len(shattered.Locks) == 0 {
		provHeader := fmt.Sprintf("<!-- nektar-source-sha256: %s -->\n", srcSHA)
		treeBytes = []byte(provHeader + md)
	}
	modelID := strings.TrimSpace(doc.ExtractorModelID)
	if modelID == "" {
		modelID = "docked-ai/declared"
	}
	return plannedFileOp{
		normPath:      normPath,
		mediaType:     mt,
		sourceSHA256:  srcSHA,
		preserveTree:  preserveExistingRawBlob,
		rawTreeBytes:  treeBytes,
		shattered:     &shattered,
		redactions:    totalRedactions,
		priorNoteSeq:  priorNoteSeq,
		modelOverride: modelID,
		sourceTag:     "ingest:ai:" + shortSHA(srcSHA),
	}, nil, false
}

func scrubIngestText(normPath, text string) (string, int, *BlockedFile) {
	sr := policy.Scrub(text)
	switch sr.Verdict {
	case policy.ScrubBlocked:
		return "", 0, &BlockedFile{
			Path:         normPath,
			BlockedRules: sr.BlockedRules,
			Reason:       sr.Reason,
		}
	case policy.ScrubDroppedLowSignal:
		return "", 0, nil
	default:
		return sr.SanitizedText, len(sr.Redactions), nil
	}
}

func (s *Service) executeIngestPlan(
	ctx context.Context,
	req Request,
	ops []plannedFileOp,
	stateMap map[string]ingestedFileState,
	res *Result,
) error {
	repo, branch := res.Repo, res.Branch
	activeByPath := s.collectActiveSeqsByPath(repo)
	cls := strings.TrimSpace(req.Class)
	if cls == "" {
		cls = "general"
	}
	distilled := req.Public || req.ScrubPrivate

	const ingestBatchTarget = 64
	type queuedFileSpan struct {
		op       plannedFileOp
		refines  []core.RefinementEdge
		lockSeqs []int64
		start    int
		count    int
	}
	var pendingInputs []memory.RememberInput
	var pendingSpans []queuedFileSpan

	flushTextBatch := func() error {
		if len(pendingInputs) == 0 {
			return nil
		}
		if s.beforeWrite != nil {
			for i := range pendingInputs {
				if err := s.beforeWrite(ctx, &pendingInputs[i]); err != nil {
					return err
				}
			}
		}
		results, err := s.mem.RememberBatch(ctx, pendingInputs)
		if err != nil {
			return err
		}
		if s.afterWrite != nil {
			for i := range results {
				if i < len(pendingInputs) && results[i] != nil {
					s.afterWrite(ctx, pendingInputs[i], results[i])
				}
			}
		}
		for _, sp := range pendingSpans {
			newSeqs := make([]int64, 0, len(sp.lockSeqs)+sp.count)
			newSeqs = append(newSeqs, sp.lockSeqs...)
			for j := sp.start; j < sp.start+sp.count && j < len(results); j++ {
				if results[j] == nil {
					continue
				}
				newSeqs = append(newSeqs, results[j].Seq)
				if results[j].CommitHash != "" {
					res.HeadCommit = results[j].CommitHash
				}
			}
			res.CommittedFiles++
			res.CreatedFragments += len(newSeqs)
			res.SupersededFragments += len(sp.refines)
			res.RedactedPII += sp.op.redactions
			stateMap[sp.op.normPath] = ingestedFileState{
				SourceSHA256:  sp.op.sourceSHA256,
				FragmentSeqs:  newSeqs,
				PendingRich:   false,
				TreeCommitted: true,
			}
			activeByPath[sp.op.normPath] = newSeqs
		}
		pendingInputs = pendingInputs[:0]
		pendingSpans = pendingSpans[:0]
		return nil
	}

	for _, op := range ops {
		prev, hasPrev := stateMap[op.normPath]
		if !op.isRichPending && op.shattered == nil && hasPrev && prev.SourceSHA256 == op.sourceSHA256 && !prev.PendingRich {
			res.SkippedUnchanged++
			continue
		}

		if op.isRichPending {
			if err := flushTextBatch(); err != nil {
				return err
			}
			treeCommitted := prev.TreeCommitted && prev.SourceSHA256 == op.sourceSHA256
			if op.storeRawTree && !treeCommitted {
				rawIn := memory.RememberInput{
					Shard:         repo,
					Branch:        branch,
					Path:          op.normPath,
					MediaType:     op.mediaType,
					Blob:          op.rawTreeBytes,
					CommitMessage: fmt.Sprintf("ingest: attach raw %s (%s)", op.normPath, shortSHA(op.sourceSHA256)),
					Source:        op.sourceTag,
					Level:         req.Level,
					Class:         cls,
					Public:        req.Public,
					BorgGroup:     req.BorgGroup,
					Principal:     req.Principal,
					AutoAnchor:    false,
				}
				if s.beforeWrite != nil {
					if err := s.beforeWrite(ctx, &rawIn); err != nil {
						return err
					}
				}
				remRes, err := s.mem.Remember(ctx, rawIn)
				if err != nil {
					return err
				}
				if s.afterWrite != nil {
					s.afterWrite(ctx, rawIn, remRes)
				}
				res.HeadCommit = remRes.CommitHash
				res.CommittedFiles++
				res.CreatedFragments++
				treeCommitted = true
			}
			stateMap[op.normPath] = ingestedFileState{
				SourceSHA256:  op.sourceSHA256,
				FragmentSeqs:  prev.FragmentSeqs,
				PendingRich:   true,
				TreeCommitted: treeCommitted,
			}
			res.PendingRichFiles = append(res.PendingRichFiles, PendingRichFile{
				Path:          op.normPath,
				AbsPath:       op.absPath,
				SourceURI:     op.sourceURI,
				MediaType:     op.mediaType,
				Size:          op.size,
				SourceSHA256:  op.sourceSHA256,
				Reason:        op.richReason,
				TreeCommitted: treeCommitted,
			})
			continue
		}

		oldSeqs := collectPriorSeqs(op.normPath, prev, activeByPath, op.priorNoteSeq)
		refines := buildSupersedesEdges(s.mem.DB(), repo, oldSeqs)
		fileInputs, lockSeqs, prepErr := s.prepareOpInputs(ctx, commitFileChunksSpec{
			req: req, repo: repo, branch: branch, class: cls, distill: distilled, op: op, refines: refines,
		}, flushTextBatch, res)
		if prepErr != nil {
			return prepErr
		}
		if len(pendingInputs) > 0 && len(pendingInputs)+len(fileInputs) > ingestBatchTarget {
			if err := flushTextBatch(); err != nil {
				return err
			}
		}
		startIdx := len(pendingInputs)
		pendingInputs = append(pendingInputs, fileInputs...)
		pendingSpans = append(pendingSpans, queuedFileSpan{
			op:       op,
			refines:  refines,
			lockSeqs: lockSeqs,
			start:    startIdx,
			count:    len(fileInputs),
		})
		if len(pendingInputs) >= ingestBatchTarget {
			if err := flushTextBatch(); err != nil {
				return err
			}
		}
	}
	return flushTextBatch()
}

func (s *Service) prepareOpInputs(
	ctx context.Context,
	spec commitFileChunksSpec,
	flushFn func() error,
	res *Result,
) ([]memory.RememberInput, []int64, error) {
	var (
		lockRefs []boundLockRef
		lockSeqs []int64
	)
	if len(spec.op.shattered.Locks) > 0 {
		if err := flushFn(); err != nil {
			return nil, nil, err
		}
		var err error
		lockRefs, lockSeqs, err = s.commitLocksForShatteredDoc(ctx, spec.req, spec.repo, spec.branch, spec.op.shattered, res)
		if err != nil {
			return nil, nil, err
		}
	}
	fileInputs, err := buildShatteredFileInputs(spec, lockRefs)
	if err != nil {
		return nil, nil, err
	}
	return fileInputs, lockSeqs, nil
}

type commitFileChunksSpec struct {
	req     Request
	repo    string
	branch  string
	class   string
	distill bool
	op      plannedFileOp
	refines []core.RefinementEdge
}

func (s *Service) collectActiveSeqsByPath(repo string) map[string][]int64 {
	out := make(map[string][]int64)
	if s.mem.DB() == nil {
		return out
	}
	frags, err := s.mem.DB().ListFragments(repo)
	if err != nil {
		return out
	}
	superseded := make(map[int64]bool)
	for _, f := range frags {
		if f.Forgotten {
			continue
		}
		prov, pErr := core.ParseProvenance(f.Provenance)
		if pErr != nil {
			continue
		}
		for _, r := range prov.Refines {
			if r.Kind == core.RefinementSupersedes && (r.TargetShard == "" || r.TargetShard == repo) {
				superseded[r.TargetSeq] = true
			}
		}
	}
	for _, f := range frags {
		if f.Forgotten || superseded[f.Seq] || f.Path == "" {
			continue
		}
		out[f.Path] = append(out[f.Path], f.Seq)
		if idx := strings.IndexByte(f.Path, '#'); idx > 0 {
			base := f.Path[:idx]
			out[base] = append(out[base], f.Seq)
		}
	}
	return out
}

func collectPriorSeqs(normPath string, prev ingestedFileState, activeByPath map[string][]int64, extraSeqs ...int64) []int64 {
	seen := make(map[int64]bool)
	var out []int64
	for _, seq := range prev.FragmentSeqs {
		if seq > 0 && !seen[seq] {
			seen[seq] = true
			out = append(out, seq)
		}
	}
	for _, seq := range activeByPath[normPath] {
		if seq > 0 && !seen[seq] {
			seen[seq] = true
			out = append(out, seq)
		}
	}
	for _, seq := range extraSeqs {
		if seq > 0 && !seen[seq] {
			seen[seq] = true
			out = append(out, seq)
		}
	}
	return out
}

func buildSupersedesEdges(db *store.DB, repo string, oldSeqs []int64) []core.RefinementEdge {
	if len(oldSeqs) == 0 {
		return nil
	}
	edges := make([]core.RefinementEdge, 0, len(oldSeqs))
	for _, seq := range oldSeqs {
		edge := core.RefinementEdge{
			Kind:        core.RefinementSupersedes,
			TargetShard: repo,
			TargetSeq:   seq,
			Reason:      "ingest:revised",
		}
		if db != nil {
			if oldRec, err := db.GetFragment(repo, seq); err == nil && oldRec.Seq > 0 {
				edge.TargetHDP = oldRec.HDP
				edge.TargetLeaf = oldRec.Leaf
			}
		}
		edges = append(edges, edge)
	}
	return edges
}

func (s *Service) loadRepoIngestState(repo, branch string) map[string]ingestedFileState {
	out := make(map[string]ingestedFileState)
	if s.mem.DB() == nil {
		return out
	}
	_, _ = s.mem.DB().GetJSON("ingest_state_v1:"+repo+":"+branch, &out)
	return out
}

func (s *Service) saveRepoIngestState(repo, branch string, st map[string]ingestedFileState) {
	if s.mem.DB() == nil || len(st) == 0 {
		return
	}
	_ = s.mem.DB().SetJSON("ingest_state_v1:"+repo+":"+branch, st)
}

func shortSHA(shaHex string) string {
	if len(shaHex) > 12 {
		return shaHex[:12]
	}
	return shaHex
}
