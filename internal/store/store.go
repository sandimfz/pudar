// Package store persists memory metadata as JSON and encrypted blobs
// on disk. Expiry handling lives here: when a memory's lifetime ends,
// its wrapped key is destroyed and its blob deleted, leaving only a
// tombstone (hash + release date).
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"pudar/internal/vault"
)

const (
	StatusActive = "active"
	StatusPurged = "purged"

	dataFile = "pudar.json"
	keyFile  = "pudar.key"
	blobsDir = "blobs"
	blobName = ".bin"
)

// Memory is one stored memory (note or photo) and its lifecycle state.
type Memory struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Kind          string `json:"kind"` // "note" or "photo"
	Mime          string `json:"mime,omitempty"`
	CreatedAt     string `json:"created_at"`
	LastOpenedAt  string `json:"last_opened_at"`
	ExpiresAt     string `json:"expires_at"`
	LifetimeDays  int    `json:"lifetime_days"`
	Status        string `json:"status"` // active | purged
	WrappedDEK    []byte `json:"wrapped_dek,omitempty"`
	TombstoneHash string `json:"tombstone_hash,omitempty"`
	PurgedAt      string `json:"purged_at,omitempty"`
}

type dataFileT struct {
	Memories []Memory `json:"memories"`
}

// Store is a file-backed memory store rooted at a data directory.
type Store struct {
	dir      string
	master   []byte
	mu       sync.Mutex
	memories []Memory
}

// Open loads (or creates) the store in dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, blobsDir), 0o700); err != nil {
		return nil, err
	}
	master, err := vault.LoadOrCreateMasterKey(filepath.Join(dir, keyFile))
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, master: master}
	b, err := os.ReadFile(filepath.Join(dir, dataFile))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var data dataFileT
	if err := json.Unmarshal(b, &data); err != nil {
		return nil, err
	}
	s.memories = data.Memories
	return s, nil
}

func (s *Store) saveLocked() error {
	b, err := json.MarshalIndent(dataFileT{Memories: s.memories}, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, dataFile)
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (s *Store) blobPath(id string) string {
	return filepath.Join(s.dir, blobsDir, id+blobName)
}

func newID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// Create encrypts plaintext, stores the blob, and records its lifetime.
func (s *Store) Create(title, kind, mime string, plaintext []byte, lifetimeDays int, now time.Time) (Memory, error) {
	wrapped, ciphertext, err := vault.Encrypt(s.master, plaintext)
	if err != nil {
		return Memory{}, err
	}
	id, err := newID()
	if err != nil {
		return Memory{}, err
	}
	if err := os.WriteFile(s.blobPath(id), ciphertext, 0o600); err != nil {
		return Memory{}, err
	}
	m := Memory{
		ID:           id,
		Title:        title,
		Kind:         kind,
		Mime:         mime,
		CreatedAt:    now.UTC().Format(time.RFC3339),
		LastOpenedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt:    now.Add(time.Duration(lifetimeDays) * 24 * time.Hour).UTC().Format(time.RFC3339),
		LifetimeDays: lifetimeDays,
		Status:       StatusActive,
		WrappedDEK:   wrapped,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.memories = append(s.memories, m)
	if err := s.saveLocked(); err != nil {
		return Memory{}, err
	}
	return m, nil
}

// List returns a copy of all memories (active and purged).
func (s *Store) List() []Memory {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Memory, len(s.memories))
	copy(out, s.memories)
	return out
}

// Get returns one memory by ID.
func (s *Store) Get(id string) (Memory, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, m := range s.memories {
		if m.ID == id {
			return m, true
		}
	}
	return Memory{}, false
}

// Decrypt returns the plaintext of an active memory.
func (s *Store) Decrypt(m Memory) ([]byte, error) {
	if m.Status != StatusActive {
		return nil, errors.New("memory is no longer available")
	}
	ciphertext, err := os.ReadFile(s.blobPath(m.ID))
	if err != nil {
		return nil, err
	}
	return vault.Decrypt(s.master, m.WrappedDEK, ciphertext)
}

// Touch records that the memory was opened and extends its lifetime
// by a full period from now.
func (s *Store) Touch(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.memories {
		m := &s.memories[i]
		if m.ID == id && m.Status == StatusActive {
			m.LastOpenedAt = now.UTC().Format(time.RFC3339)
			m.ExpiresAt = now.Add(time.Duration(m.LifetimeDays) * 24 * time.Hour).UTC().Format(time.RFC3339)
			return s.saveLocked()
		}
	}
	return errors.New("memory not found or already purged")
}

// purgeLocked destroys one memory's key and blob. Caller holds s.mu.
func (s *Store) purgeLocked(i int, now time.Time) error {
	m := &s.memories[i]
	ciphertext, err := os.ReadFile(s.blobPath(m.ID))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	sum := sha256.Sum256(ciphertext)
	m.TombstoneHash = hex.EncodeToString(sum[:])
	m.WrappedDEK = nil
	m.Status = StatusPurged
	m.PurgedAt = now.UTC().Format(time.RFC3339)
	if err := os.Remove(s.blobPath(m.ID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// LetGo immediately purges one memory ("biarkan pergi" / let it go now).
func (s *Store) LetGo(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.memories {
		if s.memories[i].ID == id && s.memories[i].Status == StatusActive {
			if err := s.purgeLocked(i, now); err != nil {
				return err
			}
			return s.saveLocked()
		}
	}
	return errors.New("memory not found or already purged")
}

// PurgeExpired destroys every active memory whose expiry has passed.
func (s *Store) PurgeExpired(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for i := range s.memories {
		m := &s.memories[i]
		if m.Status != StatusActive {
			continue
		}
		exp, err := time.Parse(time.RFC3339, m.ExpiresAt)
		if err != nil || now.Before(exp) {
			continue
		}
		if err := s.purgeLocked(i, now); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return s.saveLocked()
	}
	return nil
}
