// Command demoidp is a stand-in identity provider for the demo and the end-to-end
// tests. It creates an ES256 key at startup, publishes it as a JWKS and signs short
// lived tokens for any subject it is asked for.
//
// It has no users and no passwords: it is for local demos only and must never be
// reachable from the internet.
//
//	curl -s localhost:8088/token -d sub=alice | jq -r .access_token
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// IDP signs tokens with one in-memory key.
type IDP struct {
	key      *ecdsa.PrivateKey
	kid      string
	issuer   string
	audience string
	ttl      time.Duration
	now      func() time.Time
}

// NewIDP generates a fresh P-256 key. Its kid is derived from the public key, so a
// restarted IdP gets a new kid and the gateway fetches the new JWKS on first use.
func NewIDP(issuer, audience string, ttl time.Duration) (*IDP, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	return &IDP{
		key: key, kid: base64.RawURLEncoding.EncodeToString(sum[:12]),
		issuer: issuer, audience: audience, ttl: ttl, now: time.Now,
	}, nil
}

// JWKS returns the public key set.
func (p *IDP) JWKS() map[string]any {
	pub, _ := p.key.PublicKey.Bytes() // 0x04 || X || Y for P-256
	return map[string]any{"keys": []map[string]string{{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": p.kid,
		"x": base64.RawURLEncoding.EncodeToString(pub[1:33]),
		"y": base64.RawURLEncoding.EncodeToString(pub[33:65]),
	}}}
}

var validSubject = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// Sign issues a token for sub.
func (p *IDP) Sign(sub string) (string, error) {
	if !validSubject.MatchString(sub) {
		return "", errors.New("sub must be 1-64 characters of letters, digits, '.', '_', '@' or '-'")
	}
	now := p.now()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{
		Issuer: p.issuer, Subject: sub, Audience: jwt.ClaimStrings{p.audience},
		IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(p.ttl)),
	})
	tok.Header["kid"] = p.kid
	return tok.SignedString(p.key)
}

// Handler serves the JWKS, the token endpoint and a health check.
func (p *IDP) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "max-age=300")
		writeJSON(w, http.StatusOK, p.JWKS())
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		sub := r.PostFormValue("sub")
		if sub == "" {
			sub = "demo-user"
		}
		tok, err := p.Sign(sub)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": tok, "token_type": "Bearer", "expires_in": int(p.ttl.Seconds()),
		})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demoidp:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", ":8080", "listen address")
	issuer := flag.String("issuer", "https://auth.demo.local", "iss claim")
	audience := flag.String("audience", "go-api-gateway", "aud claim")
	ttl := flag.Duration("ttl", 15*time.Minute, "token lifetime")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	idp, err := NewIDP(*issuer, *audience, *ttl)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: *addr, Handler: idp.Handler(), ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	logger.Info("demo identity provider listening", slog.String("addr", *addr), slog.String("kid", idp.kid))
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
