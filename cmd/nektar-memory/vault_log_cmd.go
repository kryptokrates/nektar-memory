package main

import (
	"context"
	"flag"
	"fmt"
	"time"
)

func cmdVaultLog(args []string) error {
	var g globalFlags
	fs := flag.NewFlagSet("vault-log", flag.ContinueOnError)
	bindGlobalFlags(fs, &g)
	space := fs.String("space", "", "Filter Glass Wall audit log by Space/Vault name")
	limit := fs.Int("limit", 50, "Maximum number of audit log entries to return")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()
	app, err := openApp(ctx, g)
	if err != nil {
		return err
	}
	defer func() { _ = app.Close() }()

	entries, err := app.Index.ListVaultAudit(ctx, *space, *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(map[string]any{
			"ok":      true,
			"count":   len(entries),
			"entries": entries,
		})
	}
	if len(entries) == 0 {
		fmt.Println("No Glass Wall Vault/Door audit events recorded yet.")
		return nil
	}
	for _, e := range entries {
		ts := time.Unix(e.TimeUnix, 0).UTC().Format(time.RFC3339)
		fp := ""
		if e.Fingerprint != "" {
			fp = " [" + e.Fingerprint[:min(12, len(e.Fingerprint))] + "]"
		}
		fmt.Printf("%s  %-28s  space=%-14s  actor=%-10s  outcome=%-18s  target=%s%s\n",
			ts, e.Event, e.Space, e.Actor, e.Outcome, e.Target, fp)
	}
	return nil
}
