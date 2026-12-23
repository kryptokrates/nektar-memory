package service

import (
	"context"
	"os"
	"strings"

	"github.com/kryptokrates/nektar-core/memengine"
	"github.com/kryptokrates/nektar-memory/internal/judgebridge"
	"github.com/kryptokrates/nektar-memory/internal/materialize"
	"github.com/kryptokrates/nektar-memory/internal/mdsync"
	"github.com/kryptokrates/nektar-memory/internal/memindex"
)

const lastMaterializedDirsKVKey = "materialized_dirs_v1"

// MaterializeInput configures universal fragment-to-file reconstruction on App.
type MaterializeInput struct {
	Space         string `json:"space,omitempty"`
	Branch        string `json:"branch,omitempty"`
	OutPath       string `json:"outPath"`
	FilterPath    string `json:"path,omitempty"`
	Format        string `json:"format,omitempty"` // auto | md | obsidian | txt | llms-txt
	AtRef         string `json:"atRef,omitempty"`
	Unseal        bool   `json:"unseal,omitempty"`
	Force         bool   `json:"force,omitempty"`
	ReadOnlyChmod bool   `json:"readOnlyChmod,omitempty"`
	Actor         string `json:"actor,omitempty"`
}

// MaterializeOutput wraps materialize.Result with optional Immune System policy-gate metadata.
type MaterializeOutput struct {
	*materialize.Result
	JudgeGate *judgebridge.AdjudicateResponse `json:"judgeGate,omitempty"`
}

// MaterializeSafe executes fragment reconstruction for MCP and HTTP callers, strictly prohibiting --unseal.
func (a *App) MaterializeSafe(ctx context.Context, in MaterializeInput) (*MaterializeOutput, error) {
	if in.Unseal {
		return nil, materialize.ErrUnsealForbidden
	}
	return a.runMaterialize(ctx, in, false)
}

// MaterializeOperatorCLI executes fragment reconstruction from the local owner CLI (allowing explicit --unseal).
func (a *App) MaterializeOperatorCLI(ctx context.Context, in MaterializeInput) (*MaterializeOutput, error) {
	return a.runMaterialize(ctx, in, true)
}

func (a *App) runMaterialize(ctx context.Context, in MaterializeInput, allowUnseal bool) (*MaterializeOutput, error) {
	space := strings.TrimSpace(in.Space)
	if space == "" {
		space = materialize.ReadManifestSpace(in.OutPath)
	}
	if space == "" {
		cwd, _ := os.Getwd()
		if a.Engine != nil && cwd != "" {
			space = a.Engine.ResolveWorkspaceMemoryForCWD(cwd)
		}
		if space == "" || space == "default" {
			space = mdsync.DeriveProjectMemoryName(cwd)
		}
	}

	var gateResp *judgebridge.AdjudicateResponse
	if in.Unseal && allowUnseal && a.Judge != nil && a.Judge.PolicyGateEnabled() {
		actor := strings.TrimSpace(in.Actor)
		if actor == "" {
			actor = "owner"
		}
		var err error
		gateResp, err = a.Judge.CheckPolicyGate(ctx, "unseal", actor, space, in.OutPath)
		if err != nil {
			return nil, err
		}
	}

	var rulesMD []byte
	if strings.EqualFold(strings.TrimSpace(in.Format), "obsidian") || strings.EqualFold(strings.TrimSpace(in.Format), "vault") {
		rulesMD = a.buildActiveRulesMarkdown(ctx)
	}

	var freshnessFn func(ctx context.Context, sp string, seq int64) (string, string)
	if a.Index != nil {
		freshnessFn = func(fctx context.Context, sp string, seq int64) (string, string) {
			rep := a.Index.EvaluateNoteFreshness(fctx, sp, seq, 0, "")
			return string(rep.Status), memindex.FormatDriftWarningBanner(rep)
		}
	}

	principal := memengine.OwnerPrincipal()
	if !allowUnseal {
		principal.Level = memengine.DefaultPrivateNoteLevel
	}

	res, err := materialize.Materialize(ctx, a.Engine, materialize.Request{
		Space:           space,
		Branch:          in.Branch,
		OutPath:         in.OutPath,
		FilterPath:      in.FilterPath,
		Format:          in.Format,
		AtRef:           in.AtRef,
		Unseal:          in.Unseal,
		AllowUnseal:     allowUnseal,
		Force:           in.Force,
		ReadOnlyChmod:   in.ReadOnlyChmod,
		Principal:       principal,
		ActiveRulesMD:   rulesMD,
		FreshnessLookup: freshnessFn,
	})
	if err != nil {
		return nil, err
	}
	a.recordMaterializedDir(space, res.OutPath)
	return &MaterializeOutput{
		Result:    res,
		JudgeGate: gateResp,
	}, nil
}

func (a *App) recordMaterializedDir(space, outPath string) {
	if a == nil || a.DB == nil || strings.TrimSpace(space) == "" || strings.TrimSpace(outPath) == "" {
		return
	}
	st, err := os.Stat(outPath)
	if err != nil || !st.IsDir() {
		return
	}
	dirs := a.loadMaterializedDirs(space)
	for _, d := range dirs {
		if strings.EqualFold(d, outPath) {
			return
		}
	}
	dirs = append(dirs, outPath)
	_ = a.DB.SetJSON(lastMaterializedDirsKVKey+":"+strings.ToLower(space), dirs)
}

func (a *App) loadMaterializedDirs(space string) []string {
	if a == nil || a.DB == nil {
		return nil
	}
	var dirs []string
	_, _ = a.DB.GetJSON(lastMaterializedDirsKVKey+":"+strings.ToLower(strings.TrimSpace(space)), &dirs)
	return dirs
}
