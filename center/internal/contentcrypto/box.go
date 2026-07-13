// Package contentcrypto provides optional application-layer encryption for
// terminal WebSocket payloads (on top of TLS).
//
// Threat model: a TLS-terminating proxy that can read HTTPS/WSS plaintext still
// cannot read terminal frames without the out-of-band pre-shared key (PSK).
// The Center always decrypts before SSH — it is not end-to-end with the Host.
package contentcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// Label is mixed into the key so PSK reuse across products is safer.
	Label = "socket-term-content-v1"
	// WireVersion identifies the envelope format.
	WireVersion = 1
)

var (
	ErrDecrypt   = errors.New("content decrypt failed")
	ErrPlaintext = errors.New("plaintext frame not allowed when content encryption is required")
	ErrEnvelope  = errors.New("invalid encrypted envelope")
)

// Box encrypts and decrypts JSON messages with AES-256-GCM.
// Key = SHA-256(Label || 0x00 || psk).
type Box struct {
	gcm cipher.AEAD
}

// NewFromPSK derives a Box from an out-of-band pre-shared key.
// Empty psk returns (nil, nil) meaning encryption disabled.
func NewFromPSK(psk string) (*Box, error) {
	if psk == "" {
		return nil, nil
	}
	sum := sha256.Sum256([]byte(Label + "\x00" + psk))
	block, err := aes.NewCipher(sum[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{gcm: gcm}, nil
}

// Envelope is the on-wire JSON for an encrypted message.
type Envelope struct {
	E int    `json:"e"` // version, always 1
	N string `json:"n"` // base64 raw nonce
	C string `json:"c"` // base64 raw ciphertext+tag
}

// SealJSON encrypts a JSON object (already marshaled) into an Envelope.
func (b *Box) SealJSON(plain []byte) ([]byte, error) {
	if b == nil {
		return plain, nil
	}
	nonce := make([]byte, b.gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := b.gcm.Seal(nil, nonce, plain, nil)
	env := Envelope{
		E: WireVersion,
		N: base64.StdEncoding.EncodeToString(nonce),
		C: base64.StdEncoding.EncodeToString(ct),
	}
	return json.Marshal(env)
}

// OpenJSON decrypts an envelope JSON into plaintext JSON bytes.
// If the input is not an envelope and require is true, returns ErrPlaintext.
// If the input is not an envelope and require is false, returns input as-is.
func (b *Box) OpenJSON(raw []byte, require bool) ([]byte, error) {
	if b == nil {
		if looksLikeEnvelope(raw) {
			return nil, fmt.Errorf("%w: content encryption not configured on server", ErrEnvelope)
		}
		return raw, nil
	}
	if !looksLikeEnvelope(raw) {
		if require {
			return nil, ErrPlaintext
		}
		return raw, nil
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, ErrEnvelope
	}
	if env.E != WireVersion || env.N == "" || env.C == "" {
		return nil, ErrEnvelope
	}
	nonce, err := base64.StdEncoding.DecodeString(env.N)
	if err != nil {
		return nil, ErrDecrypt
	}
	ct, err := base64.StdEncoding.DecodeString(env.C)
	if err != nil {
		return nil, ErrDecrypt
	}
	plain, err := b.gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

func looksLikeEnvelope(raw []byte) bool {
	var probe struct {
		E int    `json:"e"`
		N string `json:"n"`
		C string `json:"c"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	return probe.E == WireVersion && probe.N != "" && probe.C != ""
}
