package service

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kryptokrates/nektar-core/memengine"
)

func TestBboxHandoffShareAndInboxAdoptOneCommand(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()

	sellerDir := filepath.Join(tmp, "seller")
	buyerDir := filepath.Join(tmp, "buyer")
	seller, err := Open(ctx, Config{DataDir: sellerDir, Network: "memory", JudgeURL: "off"})
	if err != nil {
		t.Fatalf("Open seller: %v", err)
	}
	defer func() { _ = seller.Close() }()

	buyer, err := Open(ctx, Config{DataDir: buyerDir, Network: "memory", JudgeURL: "off"})
	if err != nil {
		t.Fatalf("Open buyer: %v", err)
	}
	defer func() { _ = buyer.Close() }()

	buyerPub := buyer.Port.IdentityPubHex()
	sellerPub, err := seller.Port.SigningPubKeyHex(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Seller writes a contact alias for Buyer (`bob-team <buyerPub>`) resolved via bcommon/keyref.
	if err := os.WriteFile(filepath.Join(sellerDir, "aliases"), []byte("bob-team "+buyerPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seller records a verified fragment (plus a > [!LOCK] Vault block that MUST stay local!).
	_, err = seller.Remember(ctx, "owner", memengine.RememberInput{
		Shard:  "research",
		Branch: "main",
		Text:   "# Zero-Conf Value Discriminator\nAccept fast <= 10k sats; hold above threshold.\n\n> [!LOCK]\n> private-vault-note-never-leaves-device\n",
		Level:  memengine.DefaultPrivateNoteLevel,
	})
	if err != nil {
		t.Fatalf("seller.Remember: %v", err)
	}

	// 1. Seller shares & seals directly into Buyer's bbox inbox using the contact alias "bob-team"!
	buyerInbox := filepath.Join(buyerDir, "inbox")
	shareRes, err := seller.Share(ctx, ShareRequest{
		Space:           "research",
		RecipientPubHex: "bob-team",
		PriceSats:       500,
		PaymentTxID:     "1111111111111111111111111111111111111111111111111111111111111111",
		DeliverBbox:     true,
		BboxHubURL:      "dir:" + buyerInbox,
	})
	if err != nil {
		t.Fatalf("seller.Share(DeliverBbox): %v", err)
	}
	if !shareRes.BboxDelivered || shareRes.ResolvedRecipientPub != buyerPub || shareRes.BboxEnvCommitHex == "" {
		t.Fatalf("expected BboxDelivered=true to %s, got %+v", buyerPub, shareRes)
	}

	// 2. Buyer adopts with 1-command `Inbox: true` -> decrypts bbox envelope, verifies TransferHop, imports as Tainted=true!
	adoptRes, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{
		Inbox:   true,
		Space:   "team-adopted",
		Offline: true,
	})
	if err != nil {
		t.Fatalf("buyer.AdoptMemoryPacket(Inbox): %v", err)
	}
	if adoptRes.InboxDrained != 1 || adoptRes.ImportedFrags < 1 || adoptRes.OriginSignerPub != sellerPub || adoptRes.HopCount != 1 {
		t.Fatalf("unexpected inbox adopt result: %+v", adoptRes)
	}
	frags, err := buyer.DB.ListFragments("team-adopted")
	if err != nil || len(frags) == 0 {
		t.Fatalf("expected imported fragments in team-adopted, got %d err=%v", len(frags), err)
	}
	for _, f := range frags {
		if !f.Tainted {
			t.Fatalf("expected adopted fragment seq=%d to be quarantined (Tainted=true)", f.Seq)
		}
	}

	// 3. Inline `base64:<packet>` source (used by marketsvc.Engine.Buy -> /v1/adopt) also works cleanly!
	b64Res, err := buyer.AdoptMemoryPacket(ctx, AdoptRequest{
		Source:  "base64:" + shareRes.PacketBase64,
		Space:   "market-adopted",
		Offline: true,
	})
	if err != nil || b64Res.ImportedFrags < 1 {
		t.Fatalf("expected base64 adopt to succeed, got %+v err=%v", b64Res, err)
	}
}
