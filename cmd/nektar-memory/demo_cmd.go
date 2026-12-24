package main

import "github.com/kryptokrates/nektar-memory/cmd/nektar-memory/demo"

func cmdDemo(args []string) error {
	return demo.Run(args, openInDefaultBrowser)
}
