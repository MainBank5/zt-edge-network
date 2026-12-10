// Package signing signs and verifies config snapshots with Ed25519.
//
// The signature covers the exact bytes of the payload, which travels inside an
// Envelope as raw JSON. That avoids canonical-JSON pitfalls: the verifier never
// re-serialises anything, it checks the bytes it received.
package signing

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
)

type Envelope struct {
	Payload   json.RawMessage `json:"payload"`
	Signature []byte          `json:"signature"` // base64 in JSON
}

type Signer interface {
	Sign(payload []byte) []byte
}

type Verifier interface {
	Verify(payload, sig []byte) error
}

type Ed25519Signer struct{ Key ed25519.PrivateKey }

func (s Ed25519Signer) Sign(p []byte) []byte { return ed25519.Sign(s.Key, p) }

// Ed25519Verifier accepts any of several public keys so you can rotate keys
// without a flag day (publish new key, switch signer, retire old key).
type Ed25519Verifier struct{ Keys []ed25519.PublicKey }

var ErrBadSignature = errors.New("signing: signature verification failed")

func (v Ed25519Verifier) Verify(payload, sig []byte) error {
	for _, k := range v.Keys {
		if ed25519.Verify(k, payload, sig) {
			return nil
		}
	}
	return ErrBadSignature
}

func Seal(s Signer, v any) (Envelope, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{Payload: b, Signature: s.Sign(b)}, nil
}

func Open(v Verifier, e Envelope, out any) error {
	if err := v.Verify(e.Payload, e.Signature); err != nil {
		return err
	}
	return json.Unmarshal(e.Payload, out)
}
