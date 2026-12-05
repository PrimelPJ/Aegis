package keys

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadOrCreateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.Priv, second.Priv) {
		t.Fatal("reloading the key dir produced a different private key")
	}
	pub, err := LoadPublic(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, first.Pub) {
		t.Fatal("public key file does not match the identity")
	}
	msg := []byte("checkpoint root")
	if !Verify(pub, msg, first.Sign(msg)) {
		t.Fatal("valid signature rejected")
	}
	if Verify(pub, []byte("other root"), first.Sign(msg)) {
		t.Fatal("signature accepted for a different message")
	}
}

func TestPrivateKeyFileIsOwnerOnly(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 600", st.Mode().Perm())
	}
}

func TestMalformedPrivateKeyIsRejectedNotReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "signing.key")
	bad := []byte("not a pem file")
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected an error for a malformed key file")
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, bad) {
		t.Fatal("malformed key file was overwritten")
	}
}

func TestUnreadablePrivateKeyIsNotReplaced(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("file permissions are not enforced for root")
	}
	dir := t.TempDir()
	id, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signing.key")
	// Write-only: the owner can still truncate it, but cannot read it.
	if err := os.Chmod(path, 0o200); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir); err == nil {
		t.Fatal("expected an error when the key cannot be read")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.PrivateKey(again.Priv).Equal(id.Priv) {
		t.Fatal("signing key was silently replaced after a read error")
	}
}

func TestLoadPublicMalformed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "signing.pub"), []byte("junk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPublic(dir); err == nil {
		t.Fatal("expected an error for a malformed public key")
	}
}
