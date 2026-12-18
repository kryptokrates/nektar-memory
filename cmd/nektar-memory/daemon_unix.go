//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

func detachMemoryDaemonCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}
