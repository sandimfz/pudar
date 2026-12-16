package vault

import (
	"bytes"
	"crypto/rand"
	"path/filepath"
	"testing"
)

func TestEncryptDecryptRoundtrip(t *testing.T) {
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("a memory worth keeping, for a while")
	wrapped, ciphertext, err := Encrypt(master, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ciphertext, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := Decrypt(master, wrapped, ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("decrypted %q, want %q", got, plaintext)
	}
	// Destroying the wrapped key (expiry) must make the memory unrecoverable.
	if _, err := Decrypt(master, nil, ciphertext); err == nil {
		t.Fatal("decrypt without key should fail")
	}
	other := make([]byte, 32)
	if _, err := rand.Read(other); err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt(other, wrapped, ciphertext); err == nil {
		t.Fatal("decrypt with wrong master key should fail")
	}
}

func TestLoadOrCreateMasterKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pudar.key")
	k1, err := LoadOrCreateMasterKey(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateMasterKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1, k2) {
		t.Fatal("master key regenerated instead of reused")
	}
}
