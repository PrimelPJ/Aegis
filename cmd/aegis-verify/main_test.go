package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PrimelPJ/aegis/internal/audit"
	"github.com/PrimelPJ/aegis/internal/keys"
	"github.com/PrimelPJ/aegis/internal/store"
)

// buildLog writes before events, a checkpoint, then after more events, and
// returns the data dir and the byte offset where record index keepEvents starts.
func buildLog(t *testing.T, before, after int) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	add := func(n int) {
		for i := 0; i < n; i++ {
			if _, err := st.Append(audit.Event{Actor: "a", Action: "x"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(before)
	if _, err := st.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	add(after)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func keepRecords(t *testing.T, dir string, keep int) {
	t.Helper()
	path := filepath.Join(dir, "segment-00000000000000000000.log")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	off := 0
	for i := 0; i < keep; i++ {
		off += 4 + int(binary.BigEndian.Uint32(b[off:off+4]))
	}
	if err := os.WriteFile(path, b[:off], 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRunPassesOnIntactLog(t *testing.T) {
	dir := buildLog(t, 5, 2)
	var out bytes.Buffer
	if err := run(dir, 3, nil, &out); err != nil {
		t.Fatalf("intact log should verify: %v\n%s", err, out.String())
	}
}

func TestRunReportsTruncatedLogInsteadOfPanicking(t *testing.T) {
	dir := buildLog(t, 5, 2)
	keepRecords(t, dir, 3) // checkpoint covers 5, only 3 remain
	var out bytes.Buffer
	err := run(dir, -1, nil, &out)
	if err == nil || !strings.Contains(err.Error(), "LOG TRUNCATED") {
		t.Fatalf("want LOG TRUNCATED error, got %v", err)
	}
}

func TestRunInclusionProofOnTruncatedLogFailsCleanly(t *testing.T) {
	dir := buildLog(t, 5, 0)
	keepRecords(t, dir, 3)
	if err := run(dir, 1, nil, &bytes.Buffer{}); err == nil {
		t.Fatal("truncated log must not verify")
	}
}

func TestRunAllowsEventsAfterTheCheckpoint(t *testing.T) {
	dir := buildLog(t, 3, 4)
	keepRecords(t, dir, 5) // still at least the 3 the checkpoint covers
	if err := run(dir, -1, nil, &bytes.Buffer{}); err != nil {
		t.Fatalf("log longer than checkpoint is fine: %v", err)
	}
}

func TestRunPassesWithPinnedKey(t *testing.T) {
	dir := buildLog(t, 4, 1)
	pub, err := keys.LoadPublic(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if err := run(dir, 2, pub, &bytes.Buffer{}); err != nil {
		t.Fatalf("log signed by the pinned key should verify: %v", err)
	}
}

func TestRunRejectsLogResignedUnderAnotherKey(t *testing.T) {
	trusted := buildLog(t, 4, 0)
	pub, err := keys.LoadPublic(filepath.Join(trusted, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	// An attacker replaces the whole data dir with a rebuilt log and a fresh key.
	forged := buildLog(t, 4, 0)
	if err := run(forged, -1, nil, &bytes.Buffer{}); err != nil {
		t.Fatalf("without a pin the forged log is self-consistent: %v", err)
	}
	err = run(forged, -1, pub, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "UNTRUSTED SIGNER") {
		t.Fatalf("want UNTRUSTED SIGNER, got %v", err)
	}
}

func TestRunWarnsWhenKeyIsNotPinned(t *testing.T) {
	dir := buildLog(t, 2, 0)
	var out bytes.Buffer
	if err := run(dir, -1, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "no -pubkey given") {
		t.Fatalf("want an unpinned-key warning, got:\n%s", out.String())
	}
}

func TestRunChecksEveryCheckpoint(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	for c := 0; c < 3; c++ {
		for i := 0; i < 2; i++ {
			if _, err := st.Append(audit.Event{Actor: "a", Action: "x"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := st.Checkpoint(); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	var out bytes.Buffer
	if err := run(dir, -1, nil, &out); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "[PASS] checkpoint"); n != 3 {
		t.Fatalf("want 3 checkpoints verified, got %d:\n%s", n, out.String())
	}
}
