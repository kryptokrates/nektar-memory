package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattn/go-isatty"

	"github.com/kryptokrates/nektar-core/memrepo"

	"github.com/kryptokrates/nektar-memory/internal/service"
)

// cmdProof previews the Shared vs. Private boundary and exports the latest verified work session
// as a signed offline MemoryPacket `.json` file (verified in the local Nektar app or `nektar verify`).
func cmdProof(args []string) error {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			fmt.Println(`Usage: nektar proof [-out packet.json] [-preview] [-to <recipientPubHex>] [-payment-commitment <sha256:...>]

Preview Shared vs. Private boundaries and export a signed MemoryPacket (.json) (verify in the local Nektar app or with 'nektar verify').`)
			return nil
		}
	}
	return cmdShare(args)
}

func cmdShare(args []string) error {
	var g globalFlags
	var space, branch, sessionID, title, text, outFile, portalURL, bboxHubURL, bboxOffice string
	var recipientPubHex, paymentCommitment, paymentTxID string
	var seq int64
	var priceSats uint64
	var previewOnly, harvestSecrets, wholeSpace, allowDraft, anchor, openCard, copyMD, noFile, deliverBbox, asJSON bool

	fs := flag.NewFlagSet("share", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	fs.StringVar(&space, "space", "", "Source Space (auto-detected from current folder or latest work session)")
	fs.StringVar(&branch, "branch", "main", "Branch name")
	fs.StringVar(&sessionID, "session", "", "Specific work session ID to share (defaults to latest)")
	fs.Int64Var(&seq, "seq", 0, "Specific note #seq to share")
	fs.StringVar(&title, "title", "", "Optional Delegated Graph Instance title override")
	fs.StringVar(&text, "text", "", "Optional Markdown text to preview and share")
	fs.StringVar(&outFile, "out", "", "Output path for signed MemoryPacket (.json)")
	fs.StringVar(&portalURL, "portal", "", "Optional custom self-hosted verify portal URL")
	fs.StringVar(&recipientPubHex, "to", "", "Optional recipient (alice@domain, contact alias, nektar://pub/<key>@<host>, or 66-hex pubkey)")
	fs.StringVar(&paymentCommitment, "payment-commitment", "", "Optional precomputed sha256:<64-hex> blinded payment commitment for TransferHop")
	fs.StringVar(&paymentTxID, "payment-txid", "", "Optional 64-hex BSV payment txid (automatically blinded with a 32-byte random salt so raw txid never leaks)")
	fs.Uint64Var(&priceSats, "price", 0, "Optional C.O.D. / listing price in satoshis for bbox delivery")
	fs.BoolVar(&deliverBbox, "deliver", false, "Seal and deliver MemoryPacket directly to recipient's LightBSV bbox inbox")
	fs.StringVar(&bboxHubURL, "hub", "", "Optional Overlay Hub URL for -deliver bbox transport")
	fs.StringVar(&bboxOffice, "office", "", "Optional bbox office override for -deliver")
	fs.BoolVar(&previewOnly, "preview", false, "Preview 'Shared vs. Private' without writing a file")
	fs.BoolVar(&previewOnly, "dry-run", false, "Alias for -preview")
	fs.BoolVar(&openCard, "open", false, "Deprecated no-op (proofs are now verified in the local Nektar app)")
	fs.BoolVar(&copyMD, "copy", false, "Copy the concise Markdown summary for GitHub PRs / Slack to clipboard")
	fs.BoolVar(&noFile, "no-file", false, "Do not write a file on disk (print preview/summary only)")
	fs.BoolVar(&harvestSecrets, "harvest", true, "Vault any detected secrets into encrypted local Secret Doors")
	fs.BoolVar(&wholeSpace, "whole-space", false, "Export full Space archive (redacting private/locked notes as hash stubs)")
	fs.BoolVar(&allowDraft, "allow-draft", false, "Allow sharing an unverified or failed Flight-Recorder draft explicitly")
	fs.BoolVar(&anchor, "anchor", false, "Trigger immediate Clock Anchoring before generating MemoryPacket")
	fs.BoolVar(&asJSON, "json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if sessionID == "" && seq == 0 && text == "" && fs.NArg() > 0 {
		arg := strings.TrimSpace(fs.Arg(0))
		if raw, err := os.ReadFile(arg); err == nil {
			text = string(raw)
			if title == "" {
				title = strings.TrimSuffix(filepath.Base(arg), filepath.Ext(arg))
			}
		} else {
			sessionID = arg
		}
	}

	effCommitment := strings.TrimSpace(paymentCommitment)
	if rawTx := strings.TrimSpace(paymentTxID); rawTx != "" {
		if effCommitment != "" {
			return errors.New("share: pass at most one of -payment-commitment or -payment-txid")
		}
		rawBytes, dErr := hex.DecodeString(rawTx)
		if dErr != nil || len(rawBytes) != 32 {
			return errors.New("share: -payment-txid must be a 64-hex BSV transaction ID")
		}
		var salt [32]byte
		if _, rErr := rand.Read(salt[:]); rErr != nil {
			return fmt.Errorf("share: generate payment commitment salt: %w", rErr)
		}
		effCommitment = memrepo.EncodePaymentCommitment(rawTx, salt[:])
	}

	cwd, _ := os.Getwd()
	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	res, err := app.Share(ctx, service.ShareRequest{
		Space:             space,
		Branch:            branch,
		SessionID:         sessionID,
		Seq:               seq,
		Title:             title,
		Text:              text,
		CWD:               cwd,
		DryRun:            previewOnly,
		HarvestSecrets:    harvestSecrets,
		WholeSpace:        wholeSpace,
		AllowDraft:        allowDraft,
		AutoAnchor:        anchor,
		VerifyPortalURL:   portalURL,
		RecipientPubHex:   strings.TrimSpace(recipientPubHex),
		PaymentCommitment: effCommitment,
		PriceSats:         priceSats,
		DeliverBbox:       deliverBbox,
		BboxHubURL:        strings.TrimSpace(bboxHubURL),
		BboxOffice:        strings.TrimSpace(bboxOffice),
	})
	if err != nil {
		return err
	}

	isTTY := os.Getenv("NEKTAR_FORCE_TTY") == "1" || isatty.IsTerminal(os.Stdout.Fd()) || isatty.IsCygwinTerminal(os.Stdout.Fd())
	var writtenFile string
	if !previewOnly && !noFile {
		target := strings.TrimSpace(outFile)
		if target != "" {
			cleanOut := filepath.Clean(target)
			if err := os.WriteFile(cleanOut, res.ArchiveBytes, 0o600); err != nil {
				return err
			}
			writtenFile = cleanOut
		}
	}

	copied := false
	_ = copyMD
	opened := false
	_ = openCard

	if asJSON || !isTTY {
		return printJSON(res)
	}

	printHumanSharePreview(res, writtenFile, opened, copied)
	return nil
}

func printHumanSharePreview(res *service.ShareResult, writtenFile string, opened, copied bool) {
	if res == nil {
		return
	}
	if res.DryRun {
		fmt.Printf("Share Preview — %s (nothing written yet)\n\n", res.Title)
	} else {
		fmt.Printf("✓ Signed Offline Proof Bundle Ready — %s\n\n", res.Title)
	}

	fmt.Println("  [SHARED] What readers can see & verify offline:")
	for _, item := range res.Shared {
		fmt.Printf("    + %s\n", item.Label)
	}
	fmt.Println()
	fmt.Println("  [PRIVATE] What stays strictly on your machine:")
	for _, item := range res.KeptPrivate {
		fmt.Printf("    * %s\n", item.Label)
	}
	fmt.Println()

	if res.DryRun {
		fmt.Println("  Run without -preview and pass -out packet.json to write the signed MemoryPacket (verify in the local Nektar app or with `nektar verify`).")
		return
	}
	if writtenFile != "" {
		fmt.Printf("  Proof Bundle: %s\n", writtenFile)
		fmt.Printf("  Verify      : open in the local Nektar app or run: nektar verify %q\n", writtenFile)
		fmt.Printf("  Adopt CLI   : nektar adopt %q\n", writtenFile)
	}
	_ = opened
	if copied {
		fmt.Println("  Clipboard  : copied 5-line Markdown summary (ready for GitHub PR / Slack)")
	}
	fmt.Printf("\n  Note: %s\n", res.TruthNote)
}
