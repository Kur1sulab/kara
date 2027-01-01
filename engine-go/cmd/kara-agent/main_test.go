package main

import (
	"testing"
	"time"
)

func TestRunCommandCapturesStdoutStderrAndExitCode(t *testing.T) {
	stdout, stderr, rc, errStr, timedOut := runCommand(`printf hello; printf err >&2; exit 3`, 2*time.Second)
	if string(stdout) != "hello" {
		t.Fatalf("stdout = %q, want %q", stdout, "hello")
	}
	if string(stderr) != "err" {
		t.Fatalf("stderr = %q, want %q", stderr, "err")
	}
	if rc != 3 {
		t.Fatalf("rc = %d, want 3", rc)
	}
	if errStr == "" || timedOut {
		t.Fatalf("errStr=%q timedOut=%v", errStr, timedOut)
	}
}

func TestRunCommandTimeoutKillsAndReports124(t *testing.T) {
	_, _, rc, errStr, timedOut := runCommand(`sleep 2`, 50*time.Millisecond)
	if rc != 124 || errStr != "timeout" || !timedOut {
		t.Fatalf("rc=%d errStr=%q timedOut=%v", rc, errStr, timedOut)
	}
}
