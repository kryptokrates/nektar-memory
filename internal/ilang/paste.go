package ilang

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// MIT Mem-Forever v3.4 notation quick cards (English & Chinese) and opening rules for no-tool chat AIs (docs/PASTE.md).
const (
	PasteOpeningEN = "Below are a notation quick card and a hand-off note written in that notation. Read the card first, then the hand-off, then reply with just: done reading. I will ask questions after that. Items are identifiers: move items between done, next, and unverified whole without rephrasing, and put new material in a new item. A gap in the memory is not filled from recall: list the candidates, what refuted each one, and what remains, and hand it back as an ::EXCLUDE{id|candidates:...|out:candidate(the constant that refutes it);...|left:...|conf:tentative} block."

	PasteOpeningZH = "下面是一张记法速查卡和一份用这种记法写的工作交接单。请先读卡，再读交接单，然后只回一句「读完了」。后面我会提问。条目本身是标识：在 done、next、unverified 之间整条移动、不要改写，新进展另起新条。记忆里缺的东西不要靠回忆补：列出候选、每个候选被什么否掉、剩下什么，用 ::EXCLUDE{编号|candidates:…|out:候选(否掉它的常数);…|left:…|conf:tentative} 块交回来。"

	GrammarCardEN = `# iLang notation quick card (for reading a brain)

- ` + "`::NAME{k:v|k2:v2}`" + ` is one declaration block. NAME is upper case. Fields split on ` + "`|`" + `, key and value on ` + "`:`" + `.
- ` + "`::GENE{name|conf|scope}`" + ` is followed by ` + "`T:`" + ` lines (traits: I do it this way) and ` + "`A:x⇒y`" + ` lines (anti-patterns: x leads to y, don't).
- ` + "`conf:tentative|confirmed`" + ` confidence; ` + "`scope:global|project`" + ` scope; ` + "`when:condition`" + ` says when a block applies; it is not a release clause.
- ` + "`@NAME`" + ` in upper case is an entity: person, repo, machine, task.
- ` + "`::STATE{@X, k:v}`" + ` an entity's state now. ` + "`::FACT{key|value|conf}`" + ` a fact. ` + "`::PROGRESS{date|done|next|unverified}`" + ` progress.
  ` + "`::DECIDE{@X}{what|why|context}`" + ` a decision, X = who decided. ` + "`::LESSON{id|type|scope|conf}`" + ` plus the next line of prose = a lesson.
  ` + "`::BOUNDARY{never|scope}`" + ` a hard boundary: it always wins, no condition lifts it, never offer a way around it.
- How to read: take keys and values literally; no dictionary needed. An unknown block is a labelled note: read its body.
- Restating a hand-off: item by item, verbatim, keep the numbering, do not rephrase.
- Writing a block back: the whole block inside a triple-backtick fence; every key present, ` + "`none`" + ` for a key you have no material for; count the keys before sending.
- Never say DNA, gene or mutation to the user; say "I noted that" or "you told me last time".`

	GrammarCardZH = `# iLang 记法速查（读大脑用）
- ` + "`::NAME{k:v|k2:v2}`" + ` 一个声明块。NAME 大写。字段用 | 分隔，键值用 : 分隔。
- ` + "`::GENE{名|conf|scope}`" + ` 后跟 ` + "`T:`" + ` 行（特征，「我这样做」）和 ` + "`A:x⇒y`" + ` 行（反模式，「x 会导致 y，别做」）。
- ` + "`conf:tentative|confirmed`" + ` 置信度；` + "`scope:global|project`" + ` 作用域；` + "`when:条件`" + ` 说明何时生效，不是解除指引。
- ` + "`@NAME`" + ` 大写是实体：人、仓库、机器、任务。
- ` + "`::STATE{@X, k:v}`" + ` 实体此刻状态。` + "`::FACT{key|value|conf}`" + ` 事实。` + "`::PROGRESS{date|done|next|unverified}`" + ` 进度。
  ` + "`::DECIDE{@X}{what|why|context}`" + ` 决定，X＝决定者。` + "`::LESSON{id|type|scope|conf}`" + ` 加下一行正文＝教训。
  ` + "`::BOUNDARY{never|scope}`" + ` 硬边界：永远优先，不随条件变化解除，不给绕过方案。
- 读法：按字面理解键值，不需要字典。不认识的块当带标签的笔记读正文。
- 复述交接单：逐条原文、保留编号、不改写。
- 回写块：整块放三反引号围栏里；键一个不能少，没素材的键写 ` + "`无`" + `；发出前数一遍键。
- 不对用户说 DNA、gene、mutation 这些词；说「我记下来了」「上次你说过」。`
)

// PasteDoorMeta carries secret-free door metadata for the pasted ledger summary (values are NEVER included).
type PasteDoorMeta struct {
	Name         string   `json:"name"`
	Door         string   `json:"door,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Scope        []string `json:"scope,omitempty"`
	Top          bool     `json:"top"`
	LastVerified string   `json:"lastVerified,omitempty"`
	Stale        bool     `json:"stale"`
	RecoverHint  string   `json:"recoverHint,omitempty"`
}

// PasteBundle holds the assembled single-message brain context for a zero-tool chat AI.
type PasteBundle struct {
	Lang         string `json:"lang"`
	Bytes        int    `json:"bytes"`
	ApproxTokens int    `json:"approxTokens"`
	DoorsCount   int    `json:"doorsCount"`
	Text         string `json:"text"`
}

// DetectPasteLang resolves `"auto"` (CJK rune ratio >= 0.20 -> `"zh"`, else `"en"`) or normalizes an explicit `"en"`/`"zh"`.
func DetectPasteLang(text, requested string) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	switch req {
	case "zh", "cn", "zh-cn", "zh-tw":
		return "zh"
	case "en":
		return "en"
	}
	var total, cjk int
	for _, r := range text {
		if r >= 0x4E00 && r <= 0x9FFF {
			cjk++
			total++
		} else if unicode.IsLetter(r) || unicode.IsDigit(r) {
			total++
		}
	}
	if total > 0 && float64(cjk)/float64(total) >= 0.20 {
		return "zh"
	}
	return "en"
}

// ExtractHandoffDeclarationBlocks strips YAML frontmatter, `[!LOCK]`/`[!ONLY-ME]` callouts, and trailing `## ` prose
// sections from handoff/CURRENT.md, returning the clean declaration-block region for `brain paste`.
func ExtractHandoffDeclarationBlocks(handoffMD string) string {
	norm := strings.ReplaceAll(strings.TrimPrefix(handoffMD, "\xef\xbb\xbf"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	// 1. Strip optional leading YAML frontmatter (`--- ... ---`).
	if len(lines) > 0 && strings.TrimSpace(lines[0]) == "---" {
		for i := 1; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				lines = lines[i+1:]
				break
			}
		}
	}

	// 2. Strip any `> [!LOCK]` / `> [!ONLY-ME]` callouts and stop at the first `## ` prose section.
	var region []string
	inLock := false
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if !inLock && (strings.HasPrefix(t, "> [!LOCK]") || strings.HasPrefix(t, "> [!ONLY-ME]") || strings.HasPrefix(t, "> [!LOCKED]")) {
			inLock = true
			continue
		}
		if inLock {
			if strings.HasPrefix(t, ">") {
				continue
			}
			inLock = false
		}
		if strings.HasPrefix(t, "# ") && len(region) == 0 {
			continue
		}
		if strings.HasPrefix(t, "## ") {
			break
		}
		region = append(region, strings.TrimRight(line, "\r"))
	}
	cleaned := strings.TrimSpace(strings.Join(region, "\n"))
	if cleaned != "" {
		return cleaned
	}

	// Fallback: if declaration blocks sit underneath a `## ` heading, extract parsed declaration block lines directly.
	var fallback []string
	for _, db := range ParseDocumentBlocks(norm) {
		fallback = append(fallback, db.Parsed.Raw)
		fallback = append(fallback, db.BodyLines...)
	}
	return strings.TrimSpace(strings.Join(fallback, "\n"))
}

func sanitizePasteField(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", " "))
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "}", ")")
	s = strings.ReplaceAll(s, "{", "(")
	return strings.ReplaceAll(s, ",", ";")
}

func formatSecretFreeDoorsSection(doors []PasteDoorMeta) string {
	if len(doors) == 0 {
		return ""
	}
	var out []string
	out = append(out, fmt.Sprintf("::STATE{@LEDGER, rows:%d, values:omitted, note:a_key_reaches_a_model_only_when_a_next_item_names_its_door}", len(doors)))
	for _, d := range doors {
		name := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(d.Name)), "@")
		if name == "" {
			continue
		}
		doorTarget := sanitizePasteField(d.Door)
		if doorTarget == "" {
			doorTarget = "bsecret://" + strings.ToLower(name)
		}
		kind := sanitizePasteField(d.Kind)
		if kind == "" {
			kind = "token"
		}
		lastVer := sanitizePasteField(d.LastVerified)
		if lastVer == "" {
			lastVer = "none"
		}
		scope := "none"
		if len(d.Scope) > 0 {
			scope = sanitizePasteField(strings.Join(d.Scope, "/"))
		}
		rec := sanitizePasteField(d.RecoverHint)
		if rec == "" {
			rec = "none"
		}
		out = append(out, fmt.Sprintf("::STATE{@%s, door:%s, kind:%s, last_verified:%s, stale:%t, recover:%s, scope:%s, top:%t}",
			name, doorTarget, kind, lastVer, d.Stale, rec, scope, d.Top))
	}
	return strings.Join(out, "\n")
}

// BuildPasteBundle builds the canonical no-tool web-chat message (`opening + card + --- + handoff blocks + optional secret-free doors`).
func BuildPasteBundle(handoffMD, requestedLang string, doors []PasteDoorMeta) (*PasteBundle, error) {
	blocks := ExtractHandoffDeclarationBlocks(handoffMD)
	if blocks == "" {
		return nil, errors.New("ilang: handoff/CURRENT.md contains no declaration blocks to paste")
	}
	lang := DetectPasteLang(blocks, requestedLang)
	opening := PasteOpeningEN
	card := GrammarCardEN
	if lang == "zh" {
		opening = PasteOpeningZH
		card = GrammarCardZH
	}

	var b strings.Builder
	b.WriteString(opening)
	b.WriteString("\n\n")
	b.WriteString(card)
	b.WriteString("\n\n---\n\n")
	b.WriteString(blocks)
	if ledger := formatSecretFreeDoorsSection(doors); ledger != "" {
		b.WriteString("\n\n---\n\n")
		b.WriteString(ledger)
	}
	b.WriteString("\n")
	txt := b.String()
	return &PasteBundle{
		Lang:         lang,
		Bytes:        len(txt),
		ApproxTokens: (len(txt) + 3) / 4,
		DoorsCount:   len(doors),
		Text:         txt,
	}, nil
}
