// Package keygen is a library to generate keys
package keygen

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
)

// KeySize defines the size of the key
const KeySize = 32

// Key is curve25519 key.
// It is used by WireGuard to represent public and pre-shared keys.
type Key [KeySize]byte

// PrivateKey is curve25519 key.
// It is used by WireGuard to represent private keys.
type PrivateKey [KeySize]byte

// NewPrivateKey generates a new curve25519 secret key (clamped).
func newPrivateKey() (PrivateKey, error) {
	var priv [KeySize]byte
	_, err := rand.Read(priv[:])
	if err != nil {
		return PrivateKey{}, err
	}
	// Clamp as per RFC 7748
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	return PrivateKey(priv), nil
}

// Public computes the public key matching this curve25519 secret key.
// Searches use the much faster keyWalker, and this to verify the result.
func (k *PrivateKey) Public() Key {
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		panic("invalid private key: " + err.Error())
	}
	return Key(priv.PublicKey().Bytes())
}

// String returns a private key as a string
func (k *PrivateKey) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// String returns a public key as a string
func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}
