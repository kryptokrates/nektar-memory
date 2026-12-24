package ilang

import "strings"

// CheckFragmentAuthorityConflict compares a candidate fragment against an Owner-signed Legislative Authority
// fragment (§9 Memory as Law). Structured ::FACT/::DECIDE/::STATE/::BOUNDARY contradictions return a non-empty
// hardRejectReason (fail-closed); unstructured prose contradictions return softConflict = true for demotion.
func CheckFragmentAuthorityConflict(authorityText, candidateText string) (hardRejectReason string, softConflict bool) {
	authBlocks := ParseDocumentBlocks(authorityText)
	if len(authBlocks) == 0 {
		return "", false
	}
	authFacts, authBoundaries := collectAuthorityConstraints(authBlocks)
	if len(authFacts) == 0 && len(authBoundaries) == 0 {
		return "", false
	}
	if hard := checkStructuredAuthorityConflicts(candidateText, authFacts, authBoundaries); hard != "" {
		return hard, false
	}
	return "", checkProseAuthorityConflicts(candidateText, authFacts, authBoundaries)
}

func collectAuthorityConstraints(authBlocks []DocumentBlock) (map[string]string, []string) {
	authFacts := make(map[string]string)
	var authBoundaries []string
	for _, b := range authBlocks {
		switch b.Parsed.Kind {
		case "FACT", "DECIDE", "STATE":
			kv := extractAuthorityBlockKV(b.Parsed.Kind, b.Parsed.Entity, b.Parsed.KV)
			k := normAuthorityKey(kv["key"], kv["id"], b.Parsed.Entity)
			v := normAuthorityVal(kv["val"], kv["value"], kv["choice"], kv["state"])
			if k != "" && v != "" {
				authFacts[k] = v
			}
		case "BOUNDARY":
			if nv := strings.TrimSpace(b.Parsed.KV["never"]); nv != "" {
				authBoundaries = append(authBoundaries, nv)
			}
		}
	}
	return authFacts, authBoundaries
}

func checkStructuredAuthorityConflicts(candidateText string, authFacts map[string]string, authBoundaries []string) string {
	candLines := strings.Split(strings.ReplaceAll(candidateText, "\r\n", "\n"), "\n")
	for _, cb := range ParseDocumentBlocks(candidateText) {
		if reason := checkSingleCandidateBlock(cb, candLines, authFacts, authBoundaries); reason != "" {
			return reason
		}
	}
	return ""
}

func checkSingleCandidateBlock(cb DocumentBlock, candLines []string, authFacts map[string]string, authBoundaries []string) string {
	cbRaw := ""
	if cb.StartLine >= 0 && cb.EndLine <= len(candLines) && cb.StartLine < cb.EndLine {
		cbRaw = strings.Join(candLines[cb.StartLine:cb.EndLine], " ")
	}
	switch cb.Parsed.Kind {
	case "FACT", "DECIDE", "STATE":
		kv := extractAuthorityBlockKV(cb.Parsed.Kind, cb.Parsed.Entity, cb.Parsed.KV)
		k := normAuthorityKey(kv["key"], kv["id"], cb.Parsed.Entity)
		v := normAuthorityVal(kv["val"], kv["value"], kv["choice"], kv["state"])
		if k != "" && v != "" {
			if authV, exists := authFacts[k]; exists && !strings.EqualFold(authV, v) {
				return "contradicts Authority key " + k + " (" + v + " != " + authV + ")"
			}
		}
		for _, nv := range authBoundaries {
			if phraseViolatesBoundary(cbRaw, nv) {
				return "structured block violates Authority ::BOUNDARY (never: " + nv + ")"
			}
		}
	case "RULE":
		for _, nv := range authBoundaries {
			if phraseViolatesBoundary(cbRaw, nv) {
				return "rule violates Authority ::BOUNDARY (never: " + nv + ")"
			}
		}
	}
	return ""
}

func checkProseAuthorityConflicts(candidateText string, authFacts map[string]string, authBoundaries []string) bool {
	for _, nv := range authBoundaries {
		if phraseViolatesBoundary(candidateText, nv) {
			return true
		}
	}
	lowCand := strings.ToLower(strings.Join(strings.Fields(candidateText), " "))
	for k, authV := range authFacts {
		lowK := strings.ToLower(strings.ReplaceAll(k, "_", " "))
		if !strings.Contains(lowCand, strings.ToLower(k)) && (len(lowK) < 4 || !strings.Contains(lowCand, lowK)) {
			continue
		}
		if proseNegatesAuthorityValue(lowCand, strings.ToLower(authV)) {
			return true
		}
	}
	return false
}

func extractAuthorityBlockKV(kind, entity string, kv map[string]string) map[string]string {
	if len(kv) > 0 || kind != "DECIDE" || !strings.Contains(entity, ":") {
		return kv
	}
	out := make(map[string]string)
	for part := range strings.SplitSeq(entity, "|") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

func normAuthorityKey(vals ...string) string {
	for _, raw := range vals {
		s := strings.TrimPrefix(strings.TrimSpace(raw), "@")
		if s != "" && !strings.ContainsAny(s, "|:=") {
			return strings.ToLower(s)
		}
	}
	return ""
}

func normAuthorityVal(vals ...string) string {
	for _, v := range vals {
		if t := strings.Trim(strings.TrimSpace(v), `"'`); t != "" {
			return t
		}
	}
	return ""
}

func phraseViolatesBoundary(text, rawNever string) bool {
	nv := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(rawNever)), " "))
	if len(nv) < 4 {
		return false
	}
	low := strings.ToLower(strings.Join(strings.Fields(text), " "))
	idx := strings.Index(low, nv)
	if idx < 0 {
		return false
	}
	prefix := low[:idx]
	if len(prefix) > 36 {
		prefix = prefix[len(prefix)-36:]
	}
	for _, neg := range []string{"never ", "do not ", "don't ", "dont ", "avoid ", "forbid ", "block ", "prohibit ", "cannot ", "must not "} {
		if strings.Contains(prefix, neg) {
			return false
		}
	}
	return true
}

func proseNegatesAuthorityValue(lowProse, lowAuthVal string) bool {
	if lowAuthVal == "" {
		return false
	}
	for _, pat := range []string{
		"not " + lowAuthVal,
		"never " + lowAuthVal,
		"instead of " + lowAuthVal,
		"replace " + lowAuthVal,
		"deprecated " + lowAuthVal,
		"disable " + lowAuthVal,
	} {
		if strings.Contains(lowProse, pat) {
			return true
		}
	}
	if (lowAuthVal == "true" || lowAuthVal == "enabled" || lowAuthVal == "required") &&
		(strings.Contains(lowProse, "disabled") || strings.Contains(lowProse, "optional") || strings.Contains(lowProse, "false")) {
		return true
	}
	return false
}
