package memindex

import (
	"strconv"
	"strings"
)

func resolveFragTarget(fref string, bySeq map[int64]nodeMetaRow) (nodeMetaRow, bool) {
	sp, seqStr, found := strings.Cut(fref, "#")
	if !found || bySeq == nil {
		return nodeMetaRow{}, false
	}
	n, err := strconv.ParseInt(seqStr, 10, 64)
	if err != nil {
		return nodeMetaRow{}, false
	}
	r, exists := bySeq[n]
	if !exists || (sp != "" && r.shard != "" && r.shard != sp) {
		return nodeMetaRow{}, false
	}
	return r, true
}

// resolveTargetToNode resolves direct frag:<space>#<seq> or seq: targets first, falling back to normalized path/stem/alias.
func resolveTargetToNode(dstTarget string, byKey map[string]nodeMetaRow, bySeq ...map[int64]nodeMetaRow) (nodeMetaRow, bool) {
	if fref, ok := strings.CutPrefix(dstTarget, "frag:"); ok && len(bySeq) > 0 {
		return resolveFragTarget(fref, bySeq[0])
	}
	if s, ok := strings.CutPrefix(dstTarget, "seq:"); ok && len(bySeq) > 0 && bySeq[0] != nil {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if r, exists := bySeq[0][n]; exists {
				return r, true
			}
		}
	}
	if r, ok := byKey[dstTarget]; ok {
		return r, true
	}
	if stem := NormalizeGraphStem(dstTarget); stem != "" {
		r, ok := byKey[stem]
		return r, ok
	}
	return nodeMetaRow{}, false
}
