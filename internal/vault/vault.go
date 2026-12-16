// Package vault implements per-memory encryption keys. Each memory has
// its own data key (DEK) wrapped by a local master key; destroying the
// wrapped DEK is what makes a memory unrecoverable ("crypto-shredding").
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
)

// LoadOrCreateMasterKey reads the 32-byte master key file, creating it
// with mode 0600 on first use.
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			return nil, err
		}
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("master key corrupt")
	}
	return b, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(key, plaintext []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, plaintext, nil), nil
}

func open(key, sealed []byte) ([]byte, error) {
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < g.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], nil)
}

// Encrypt encrypts plaintext under a fresh per-memory key and returns
// the wrapped key (under master) plus the ciphertext (nonce-prefixed).
func Encrypt(master, plaintext []byte) (wrappedDEK, ciphertext []byte, err error) {
	deks := make([]byte, 32)
	if _, err := rand.Read(deks); err != nil {
		return nil, nil, err
	}
	ciphertext, err = seal(deks, plaintext)
	if err != nil {
		return nil, nil, err
	}
	wrappedDEK, err = seal(master, deks)
	if err != nil {
		return nil, nil, err
	}
	return wrappedDEK, ciphertext, nil
}

// Decrypt reverses Encrypt. It fails once the wrapped DEK is destroyed.
func Decrypt(master, wrappedDEK, ciphertext []byte) ([]byte, error) {
	deks, err := open(master, wrappedDEK)
	if err != nil {
		return nil, err
	}
	return open(deks, ciphertext)
}
