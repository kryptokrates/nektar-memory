package service

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/kryptokrates/nektar-core/discovery"
	"github.com/kryptokrates/nektar-core/memengine"
)

func resolveSponsorNotarizeRelays(netName string, offlineMode bool, hubURLs []string) []string {
	if netName == "memory" || offlineMode {
		return nil
	}
	sponsorEnv := strings.TrimSpace(os.Getenv("NEKTAR_NOTARIZE_URL"))
	if sponsorEnv == "" {
		sponsorEnv = strings.TrimSpace(os.Getenv("NEKTAR_SPONSOR_NOTARIZE_URL"))
	}
	if strings.EqualFold(sponsorEnv, "off") || strings.EqualFold(sponsorEnv, "none") {
		return nil
	}
	if sponsorEnv != "" {
		return []string{sponsorEnv}
	}
	if len(hubURLs) > 0 {
		return append([]string(nil), hubURLs...)
	}
	return discovery.DefaultSeedHosts(netName)
}

func (a *App) loadExactPathTextForProvenance(ctx context.Context, space, _, exactRelPath string) string {
	if a == nil || a.Engine == nil || a.DB == nil {
		return ""
	}
	targetNorm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(exactRelPath)), "./")
	if targetNorm == "" {
		return ""
	}
	frags, err := a.DB.ListFragments(space)
	if err != nil || len(frags) == 0 {
		return ""
	}
	hasHash := strings.Contains(targetNorm, "#")
	prefixLower := strings.ToLower(targetNorm) + "#"
	var bestExactSeq int64
	bestExactIdx := -1
	var slotRecs []int
	for i, f := range frags {
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(f.Path)), "./")
		if strings.EqualFold(p, targetNorm) {
			if f.Seq >= bestExactSeq {
				bestExactSeq = f.Seq
				bestExactIdx = i
			}
		} else if !hasHash && strings.HasPrefix(strings.ToLower(p), prefixLower) {
			slotRecs = append(slotRecs, i)
		}
	}
	opts := memengine.OpenPlaintextOpts{Principal: memengine.OwnerPrincipal()}
	if bestExactIdx >= 0 {
		if plain, ok := a.Engine.OpenFragmentPlaintext(ctx, frags[bestExactIdx], opts); ok {
			return string(plain)
		}
	}
	if len(slotRecs) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, idx := range slotRecs {
		if plain, ok := a.Engine.OpenFragmentPlaintext(ctx, frags[idx], opts); ok {
			sb.Write(plain)
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}
