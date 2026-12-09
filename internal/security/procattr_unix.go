//go:build !windows

package security

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// prepareShellCmdSession runs the shell child in its own session so the whole process group can be SIGKILLed on timeout/cancel (including children).
func prepareShellCmdSession(cmd *exec.Cmd) error {
	if cmd == nil {
		return nil
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	return nil
}

// terminateProcessGroup sends SIGKILL to the process group of rootPID; falls back to cmd.Process.Pid when rootPID is 0.
func terminateProcessGroup(rootPID int, cmd *exec.Cmd) {
	pid := rootPID
	if pid <= 0 && cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	if pid <= 0 {
		return
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		if cmd != nil && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
}

// terminateCmdTree makes a best-effort attempt to terminate cmd and its process group (on Unix, after Setsid the PGID equals the first process PID).
func terminateCmdTree(cmd *exec.Cmd) {
	terminateProcessGroup(0, cmd)
}

// stopProcessGroup gives the whole job a grace period to release resources.
func stopProcessGroup(pid int, cmd *exec.Cmd) {
	if pid > 0 {
		_ = syscall.Kill(-pid, syscall.SIGTERM)
	}
}

func processGroupExists(pid int) bool {
	if pid <= 0 || syscall.Kill(-pid, 0) == syscall.ESRCH {
		return false
	}
	// A killed child can remain as a zombie until its reaper runs. Zombies no longer consume
	// resources and must not keep a task scope open forever.
	live := false
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return true
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// stat: pid (comm) state ppid pgrp ...
		closeParen := strings.LastIndexByte(string(data), ')')
		if closeParen < 0 || closeParen+2 >= len(data) {
			continue
		}
		fields := strings.Fields(string(data[closeParen+2:]))
		if len(fields) < 3 {
			continue
		}
		state := fields[0]
		pgrp, _ := strconv.Atoi(fields[2])
		if pgrp == pid && state != "Z" {
			live = true
			break
		}
	}
	return live
}
