// Package auth verifies JWT bearer tokens against a JSON Web Key Set and API keys
// against stored SHA-256 digests.
package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"sync"
	"time"
)

// ErrUnknownKey means no key in the set matches the token's key ID.
var ErrUnknownKey = errors.New("unknown signing key")

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type verificationKey struct {
	pub crypto.PublicKey
	alg string // empty when the JWK does not pin an algorithm
}

// KeySet caches the public keys of a JWKS and refreshes them from their source.
type KeySet struct {
	source     func(ctx context.Context) ([]byte, error)
	logger     *slog.Logger
	minRefresh time.Duration
	now        func() time.Time

	mu          sync.RWMutex
	keys        map[string]verificationKey
	lastAttempt time.Time
	refreshMu   sync.Mutex // serialises fetches so a burst of unknown kids makes one request
}

// NewRemoteKeySet loads keys from an http(s) URL.
func NewRemoteKeySet(url string, client *http.Client, logger *slog.Logger) *KeySet {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	fetch := func(ctx context.Context) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("jwks endpoint returned %s", resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	return newKeySet(fetch, logger)
}

// NewFileKeySet loads keys from a local JWKS file.
func NewFileKeySet(path string, logger *slog.Logger) *KeySet {
	return newKeySet(func(context.Context) ([]byte, error) { return os.ReadFile(path) }, logger) //nolint:gosec // operator-supplied path
}

func newKeySet(src func(context.Context) ([]byte, error), logger *slog.Logger) *KeySet {
	return &KeySet{source: src, logger: logger, minRefresh: time.Minute, now: time.Now, keys: map[string]verificationKey{}}
}

// Refresh fetches and replaces the key set. On failure the previous keys are kept.
func (ks *KeySet) Refresh(ctx context.Context) error {
	ks.refreshMu.Lock()
	defer ks.refreshMu.Unlock()
	ks.mu.Lock()
	ks.lastAttempt = ks.now()
	ks.mu.Unlock()

	data, err := ks.source(ctx)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	keys, err := parseJWKS(data)
	if err != nil {
		return err
	}
	ks.mu.Lock()
	ks.keys = keys
	ks.mu.Unlock()
	ks.logger.Info("jwks loaded", slog.Int("keys", len(keys)))
	return nil
}

// Run refreshes the key set every interval until ctx is cancelled.
func (ks *KeySet) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := ks.Refresh(ctx); err != nil && ctx.Err() == nil {
				ks.logger.Warn("jwks refresh failed, keeping previous keys", slog.Any("error", err))
			}
		}
	}
}

// Lookup returns the key for kid. On a miss it refreshes once, but never more often
// than once per minute, so forged kids cannot be used to hammer the JWKS endpoint.
func (ks *KeySet) Lookup(ctx context.Context, kid string) (verificationKey, error) {
	if k, ok := ks.get(kid); ok {
		return k, nil
	}
	ks.mu.RLock()
	recent := ks.now().Sub(ks.lastAttempt) < ks.minRefresh
	ks.mu.RUnlock()
	if !recent {
		if err := ks.Refresh(ctx); err != nil {
			ks.logger.Warn("jwks refresh on unknown kid failed", slog.Any("error", err))
		}
		if k, ok := ks.get(kid); ok {
			return k, nil
		}
	}
	return verificationKey{}, ErrUnknownKey
}

// Len returns the number of cached keys.
func (ks *KeySet) Len() int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return len(ks.keys)
}

func (ks *KeySet) get(kid string) (verificationKey, bool) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	k, ok := ks.keys[kid]
	return k, ok
}

func parseJWKS(data []byte) (map[string]verificationKey, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse jwks: %w", err)
	}
	keys := make(map[string]verificationKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := k.publicKey()
		if err != nil {
			return nil, fmt.Errorf("jwks key %q: %w", k.Kid, err)
		}
		keys[k.Kid] = verificationKey{pub: pub, alg: k.Alg}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks has no signing keys")
	}
	return keys, nil
}

func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64(k.E)
		if err != nil {
			return nil, err
		}
		if len(n) < 256 {
			return nil, errors.New("RSA modulus shorter than 2048 bits")
		}
		if len(e) > 4 {
			return nil, errors.New("RSA exponent too large")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		x, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64(k.Y)
		if err != nil {
			return nil, err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) != size || len(y) != size {
			return nil, errors.New("EC coordinates have the wrong length")
		}
		// ParseUncompressedPublicKey also checks that the point is on the curve.
		return ecdsa.ParseUncompressedPublicKey(curve, append(append([]byte{4}, x...), y...))
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		x, err := b64(k.X)
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("Ed25519 key has the wrong length")
		}
		return ed25519.PublicKey(x), nil
	default:
		return nil, fmt.Errorf("unsupported key type %q", k.Kty)
	}
}

func b64(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64url: %w", err)
	}
	return b, nil
}
