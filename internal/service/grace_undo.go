package service

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

// ErrNoPendingUndo is returned when no auto-captured memory is currently inside the 5-minute undo window.
var ErrNoPendingUndo = errors.New("undo: no recent auto-saved memory inside the 5-minute undo window")

// PendingUndoItem describes one auto-captured memory still held out of BSV anchoring inside the 5-minute undo window.
type PendingUndoItem struct {
	ID           string `json:"id"`
	SessionID    string `json:"sessionId,omitempty"`
	Space        string `json:"space"`
	Seq          int64  `json:"seq,omitempty"`
	Kind         string `json:"kind,omitempty"`
	Preview      string `json:"preview"`
	RemainingSec int64  `json:"remainingSec"`
	ExpiresUnix  int64  `json:"expiresAt"`
}

// UndoResult confirms an auto-saved Memory Fragment was cleanly removed before Clock Anchoring.
type UndoResult struct {
	OK        bool   `json:"ok"`
	CaptureID string `json:"captureId"`
	Space     string `json:"space"`
	Seq       int64  `json:"seq,omitempty"`
	Preview   string `json:"preview"`
}

// ListPendingUndo returns all active auto-captured items still inside their 5-minute pre-anchor undo window,
// ordered newest first.
func (a *App) ListPendingUndo() []PendingUndoItem {
	if a == nil || a.Grace == nil {
		return nil
	}
	active := a.Grace.ListActive()
	if len(active) == 0 {
		return nil
	}
	now := time.Now()
	items := make([]PendingUndoItem, 0, len(active))
	for _, ent := range active {
		rem := int64(time.Until(ent.ExpiresAt).Seconds())
		if rem < 0 {
			rem = 0
		}
		preview := strings.TrimSpace(ent.Directive.Text)
		if first, _, ok := strings.Cut(preview, "\n"); ok {
			preview = strings.TrimSpace(first)
		}
		if len(preview) > 90 {
			preview = preview[:87] + "..."
		}
		items = append(items, PendingUndoItem{
			ID:           ent.ID,
			SessionID:    ent.SessionID,
			Space:        ent.Directive.Space,
			Seq:          ent.NoteSeq,
			Kind:         string(ent.Directive.Kind),
			Preview:      preview,
			RemainingSec: rem,
			ExpiresUnix:  ent.ExpiresAt.Unix(),
		})
	}
	_ = now
	sort.Slice(items, func(i, j int) bool {
		return items[i].ExpiresUnix > items[j].ExpiresUnix
	})
	return items
}

// UndoPendingCapture cancels an auto-captured note within its 5-minute GraceQueue window,
// forgets the local unanchored fragment, removes it from FTS5, and unmarks any linked work session.
// When captureID is empty, the most recent pending capture is undone.
func (a *App) UndoPendingCapture(ctx context.Context, captureID string) (*UndoResult, error) {
	if a == nil || a.Grace == nil {
		return nil, ErrNoPendingUndo
	}
	targetID := strings.TrimSpace(captureID)
	if targetID == "" {
		items := a.ListPendingUndo()
		if len(items) == 0 {
			return nil, ErrNoPendingUndo
		}
		targetID = items[0].ID
	}
	ent, ok := a.Grace.Undo(targetID)
	if !ok {
		return nil, ErrNoPendingUndo
	}
	if ent.NoteSeq > 0 && strings.TrimSpace(ent.Directive.Space) != "" {
		if a.Engine != nil {
			_ = a.Engine.Forget(ctx, ent.Directive.Space, ent.NoteSeq)
		}
		if a.Index != nil {
			_ = a.Index.DeleteFragment(ctx, ent.Directive.Space, ent.NoteSeq)
			_ = a.Index.UnmarkSessionPromoted(ctx, ent.Directive.Space, ent.NoteSeq)
		}
	}
	preview := strings.TrimSpace(ent.Directive.Text)
	if first, _, hasNL := strings.Cut(preview, "\n"); hasNL {
		preview = strings.TrimSpace(first)
	}
	return &UndoResult{
		OK:        true,
		CaptureID: ent.ID,
		Space:     ent.Directive.Space,
		Seq:       ent.NoteSeq,
		Preview:   preview,
	}, nil
}

// WorkImpactStats returns live cross-agent reuse & daily work-capture metrics.
func (a *App) WorkImpactStats(ctx context.Context) (*memindex.WorkImpactStats, error) {
	if a == nil || a.Index == nil {
		return &memindex.WorkImpactStats{}, nil
	}
	return a.Index.WorkImpactStats(ctx)
}
