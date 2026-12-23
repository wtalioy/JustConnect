//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDomainFailureRollsBackOnceWithoutExposingArguments(t *testing.T) {
	f := newApplyFixture(t)
	f.dnsHook = applyDNS
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("CALLS", filepath.Join(dir, "calls"))
	const recorder = `#!/bin/sh
echo "$1" >> "$CALLS"
if [ "$1" = domain ]; then echo "private: $*" >&2; exit 42; fi
`
	if err := os.WriteFile(filepath.Join(dir, "resolvectl"), []byte(recorder), 0700); err != nil {
		t.Fatal(err)
	}
	_, _, err := f.apply(t, []string{"10.50.0.0/16"})
	if err == nil || !strings.Contains(err.Error(), "domain") || !strings.Contains(err.Error(), "exit status 42") ||
		strings.Contains(err.Error(), "campus.example.edu") || strings.Contains(err.Error(), "private") {
		t.Errorf("unsafe or incomplete command diagnostic: %v", err)
	}
	calls, err := os.ReadFile(os.Getenv("CALLS"))
	if err != nil || string(calls) != "default-route\ndns\ndomain\nrevert\n" || f.record(t) != nil {
		t.Fatalf("DNS apply/rollback sequence: %q (%v)", calls, err)
	}
}

// Automatic routing has exactly one supported DNS mechanism: an active
// systemd-resolved. Anything else must fail detectability before a connection
// starts, so the application can explain the requirement.
func TestDetectDNSModeRequiresActiveResolved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 192.168.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := detectDNSModeAt(path)
	if err == nil || !strings.Contains(err.Error(), "systemd-resolved") {
		t.Fatalf("a plain resolv.conf must be rejected: %v", err)
	}
	if _, err := detectDNSModeAt(filepath.Join(dir, "missing.conf")); err == nil {
		t.Fatal("a missing resolv.conf must be reported as unusable")
	}
}

func TestDetectDNSModeRequiresExclusiveStub(t *testing.T) {
	originalLookPath := lookPath
	t.Cleanup(func() { lookPath = originalLookPath })
	lookPath = func(string) (string, error) { return "/usr/bin/resolvectl", nil }

	dir := t.TempDir()
	stub := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(stub, []byte("nameserver\t127.0.0.53 # local stub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if mode, err := detectDNSModeAt(stub); err != nil || mode != dnsModeResolved {
		t.Fatalf("stub detection produced %q, %v", mode, err)
	}

	uplink := filepath.Join(dir, "uplink.conf")
	for _, contents := range []string{
		"nameserver 10.0.0.1\n", "# nameserver 127.0.0.53\n", "nameserver 127.0.0.530\n",
		"nameserver 127.0.0.53\nnameserver 10.0.0.1\n",
	} {
		if err := os.WriteFile(uplink, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := detectDNSModeAt(uplink); err == nil {
			t.Fatalf("configuration bypassing the DNS stub was accepted: %q", contents)
		}
	}

	// A missing resolvectl makes an active resolved unusable.
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	if _, err := detectDNSModeAt(stub); err == nil || !strings.Contains(err.Error(), "resolvectl") {
		t.Fatalf("missing resolvectl must be reported: %v", err)
	}
}
