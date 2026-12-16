package store

import (
	"os"
	"testing"
	"time"
)

func TestCreateOpenAndExpire(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	m, err := s.Create("Lama", "note", "", []byte("hello memory"), 30, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Decrypt(m)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello memory" {
		t.Fatalf("decrypted %q", got)
	}

	// Expiry destroys the key and the blob, keeping only a tombstone.
	if err := s.PurgeExpired(now.Add(31 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	purged, ok := s.Get(m.ID)
	if !ok || purged.Status != StatusPurged {
		t.Fatalf("expected purged memory, got %+v", purged)
	}
	if purged.WrappedDEK != nil {
		t.Fatal("wrapped key should be destroyed")
	}
	if purged.TombstoneHash == "" || purged.PurgedAt == "" {
		t.Fatal("tombstone hash/date missing")
	}
	if _, err := os.Stat(s.blobPath(m.ID)); !os.IsNotExist(err) {
		t.Fatalf("blob should be deleted, stat err = %v", err)
	}
	if _, err := s.Decrypt(purged); err == nil {
		t.Fatal("purged memory should not decrypt")
	}
}

func TestTouchExtendsLifetime(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	m, err := s.Create("Kenangan", "note", "", []byte("x"), 30, now)
	if err != nil {
		t.Fatal(err)
	}
	later := now.Add(20 * 24 * time.Hour)
	if err := s.Touch(m.ID, later); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(m.ID)
	want := later.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	if got.ExpiresAt != want {
		t.Fatalf("expiry = %s, want %s", got.ExpiresAt, want)
	}
	// Still alive just before the extended expiry.
	if err := s.PurgeExpired(later.Add(29 * 24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.Get(m.ID); again.Status != StatusActive {
		t.Fatal("memory purged before extended expiry")
	}
}
