package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kryptokrates/nektar-memory/internal/fraglaw"
	"github.com/kryptokrates/nektar-memory/internal/service"
)

func parseSpaceSeqArg(raw string) (string, int64, error) {
	s := strings.TrimSpace(raw)
	sp, sqStr, ok := strings.Cut(s, "#")
	if !ok {
		return "", 0, fmt.Errorf("expected <space>#<seq> reference (got %q)", raw)
	}
	seq, err := strconv.ParseInt(strings.TrimSpace(sqStr), 10, 64)
	if err != nil || seq <= 0 || strings.TrimSpace(sp) == "" {
		return "", 0, fmt.Errorf("invalid <space>#<seq> reference %q", raw)
	}
	return strings.TrimSpace(sp), seq, nil
}

func loopbackExploreURL(addr, space string, seq int64) (string, bool) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return "", false
	}
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return "", false
		}
	}
	return (&url.URL{
		Scheme: "http",
		Host:   net.JoinHostPort(host, port),
		Path:   fmt.Sprintf("/v1/spaces/%s/fragments/%d/explore", space, seq),
	}).String(), true
}

func tryFetchExploreHTTP(ctx context.Context, addr, space string, seq int64) (*fraglaw.FragmentLineageReport, bool, error) {
	u, ok := loopbackExploreURL(addr, space, seq)
	if !ok {
		return nil, false, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, nil
	}
	cli := &http.Client{Timeout: 5 * time.Second}
	resp, dErr := cli.Do(req) //nolint:gosec // G704: loopbackExploreURL strictly enforces loopback host/port
	if dErr != nil {
		return nil, false, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, true, fmt.Errorf("daemon returned %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var rep fraglaw.FragmentLineageReport
	if json.Unmarshal(raw, &rep) != nil {
		return nil, false, nil
	}
	return &rep, true, nil
}

func fetchExploreReport(ctx context.Context, g globalFlags, space string, seq int64) (*fraglaw.FragmentLineageReport, error) {
	if rep, handled, err := tryFetchExploreHTTP(ctx, g.listenAddr(), space, seq); handled {
		return rep, err
	}
	app, err := service.Open(ctx, g.appConfig())
	if err != nil {
		return nil, err
	}
	defer func() { _ = app.Close() }()
	return app.InspectFragmentLineage(ctx, space, seq)
}

func printExploreLineage(rep *fraglaw.FragmentLineageReport) {
	if len(rep.Ancestors) > 0 {
		fmt.Println("\nAncestors:")
		for _, a := range rep.Ancestors {
			status := ""
			if a.Dangling {
				status = " [dangling]"
			} else if a.Forgotten {
				status = " [forgotten]"
			}
			fmt.Printf("  - %s#%d (%s, depth %d)%s\n", a.Space, a.Seq, a.Relation, a.Depth, status)
		}
	}
	if len(rep.Descendants) > 0 {
		fmt.Println("\nDescendants:")
		for _, d := range rep.Descendants {
			fmt.Printf("  - %s#%d (%s, depth %d)\n", d.Space, d.Seq, d.Relation, d.Depth)
		}
	}
}

func printExploreBacklinks(rep *fraglaw.FragmentLineageReport) {
	if len(rep.Backlinks) > 0 {
		fmt.Println("\nBacklinks:")
		for _, bl := range rep.Backlinks {
			fmt.Printf("  - %s#%d (%s)\n", bl.Space, bl.Seq, bl.Kind)
		}
	}
	if len(rep.Receipts) > 0 {
		fmt.Println("\nCited-by Receipts:")
		for _, r := range rep.Receipts {
			fmt.Printf("  - %s (%s)\n", r.ReceiptHash, r.Tier)
		}
	}
}

func cmdExplore(mode string, args []string) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	var g globalFlags
	bindGlobalFlags(fs, &g)
	asJSON := fs.Bool("json", false, "Emit JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: nektar-memory %s [--json] <space>#<seq>", mode)
	}
	space, seq, err := parseSpaceSeqArg(fs.Arg(0))
	if err != nil {
		return err
	}
	rep, err := fetchExploreReport(context.Background(), g, space, seq)
	if err != nil {
		return err
	}
	if *asJSON {
		raw, mErr := json.MarshalIndent(rep, "", "  ")
		if mErr != nil {
			return mErr
		}
		fmt.Println(string(raw))
		return nil
	}
	fmt.Printf("Fragment: %s#%d  Zone: %s  Domain: %s  Epoch: E%d\n", rep.Space, rep.Seq, rep.AccessZone, rep.Domain, rep.Epoch)
	if rep.HDP != "" {
		fmt.Printf("HDP: %s  Leaf: %s\n", rep.HDP, rep.Leaf)
	}
	if rep.CommitHash != "" {
		fmt.Printf("Commit: %s\n", rep.CommitHash)
	}
	if mode == "fragment" && rep.Root != nil && rep.Root.Text != "" {
		fmt.Printf("\n%s\n", rep.Root.Text)
	}
	if mode != "backlinks" {
		printExploreLineage(rep)
	}
	printExploreBacklinks(rep)
	return nil
}
