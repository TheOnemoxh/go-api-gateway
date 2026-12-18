package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

type keys struct {
	rsa *rsa.PrivateKey
	ec  *ecdsa.PrivateKey
	ed  ed25519.PrivateKey
}

var testKeys = func() keys {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, d, _ := ed25519.GenerateKey(rand.Reader)
	return keys{rsa: r, ec: e, ed: d}
}()

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func jwksJSON(t *testing.T, extra ...map[string]string) []byte {
	t.Helper()
	ecBytes, err := testKeys.ec.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	set := []map[string]string{
		{
			"kty": "RSA", "kid": "rsa-1", "use": "sig", "alg": "RS256",
			"n": enc(testKeys.rsa.N.Bytes()), "e": enc(big.NewInt(int64(testKeys.rsa.E)).Bytes()),
		},
		{"kty": "EC", "kid": "ec-1", "crv": "P-256", "x": enc(ecBytes[1:33]), "y": enc(ecBytes[33:])},
		{"kty": "OKP", "kid": "ed-1", "crv": "Ed25519", "x": enc(testKeys.ed.Public().(ed25519.PublicKey))},
	}
	set = append(set, extra...)
	b, _ := json.Marshal(map[string]any{"keys": set})
	return b
}

func sign(t *testing.T, method jwt.SigningMethod, kid string, key crypto.Signer, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func claims(mut func(jwt.MapClaims)) jwt.MapClaims {
	now := time.Now()
	c := jwt.MapClaims{
		"sub": "user-42", "iss": "https://issuer.test", "aud": "gateway",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	if mut != nil {
		mut(c)
	}
	return c
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func fileKeySet(t *testing.T) *KeySet {
	t.Helper()
	path := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(path, jwksJSON(t), 0o600); err != nil {
		t.Fatal(err)
	}
	ks := NewFileKeySet(path, discard())
	if err := ks.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return ks
}

func verifier(t *testing.T, ks *KeySet) *JWTVerifier {
	t.Helper()
	return NewJWTVerifier(config.JWT{
		Issuer: "https://issuer.test", Audience: "gateway",
		Algorithms: []string{"RS256", "ES256", "EdDSA"}, Leeway: config.Duration(5 * time.Second),
	}, ks)
}

func TestJWTVerify(t *testing.T) {
	v := verifier(t, fileKeySet(t))
	ctx := context.Background()
	hmacConfusion := func() string {
		// Classic algorithm confusion: an HS256 token "signed" with the RSA public key.
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims(nil))
		tok.Header["kid"] = "rsa-1"
		s, _ := tok.SignedString(testKeys.rsa.N.Bytes())
		return s
	}()
	noneToken := func() string {
		tok := jwt.NewWithClaims(jwt.SigningMethodNone, claims(nil))
		tok.Header["kid"] = "rsa-1"
		s, _ := tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
		return s
	}()
	valid := sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(nil))
	tampered := valid[:len(valid)-4] + "AAAA"

	cases := []struct {
		name  string
		token string
		ok    bool
	}{
		{"rs256", valid, true},
		{"es256", sign(t, jwt.SigningMethodES256, "ec-1", testKeys.ec, claims(nil)), true},
		{"eddsa", sign(t, jwt.SigningMethodEdDSA, "ed-1", testKeys.ed, claims(nil)), true},
		{"expired beyond leeway", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) {
			c["exp"] = time.Now().Add(-time.Minute).Unix()
		})), false},
		{"expired within leeway", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) {
			c["exp"] = time.Now().Add(-2 * time.Second).Unix()
		})), true},
		{"no exp", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) { delete(c, "exp") })), false},
		{"not yet valid", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) {
			c["nbf"] = time.Now().Add(time.Hour).Unix()
		})), false},
		{"wrong issuer", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) { c["iss"] = "evil" })), false},
		{"wrong audience", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) { c["aud"] = "other" })), false},
		{"no subject", sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) { delete(c, "sub") })), false},
		{"unknown kid", sign(t, jwt.SigningMethodRS256, "nope", testKeys.rsa, claims(nil)), false},
		{"kid pinned to another alg", sign(t, jwt.SigningMethodPS256, "rsa-1", testKeys.rsa, claims(nil)), false},
		{"key from another kid", sign(t, jwt.SigningMethodES256, "ec-1", mustEC(t), claims(nil)), false},
		{"tampered signature", tampered, false},
		{"hmac with public key", hmacConfusion, false},
		{"alg none", noneToken, false},
		{"garbage", "not.a.jwt", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sub, err := v.Verify(ctx, tc.token)
			if tc.ok && (err != nil || sub != "user-42") {
				t.Fatalf("want valid, got sub=%q err=%v", sub, err)
			}
			if !tc.ok && err == nil {
				t.Fatal("invalid token accepted")
			}
		})
	}
}

func mustEC(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRemoteKeySetRefreshOnUnknownKidIsRateLimited(t *testing.T) {
	var hits atomic.Int32
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(jwksJSON(t))
	}))
	defer srv.Close()

	ks := NewRemoteKeySet(srv.URL, nil, discard())
	now := time.Unix(1_000_000, 0)
	ks.now = func() time.Time { return now }
	ctx := context.Background()

	// First lookup of a known kid triggers the initial load.
	if _, err := ks.Lookup(ctx, "rsa-1"); err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if hits.Load() != 1 || ks.Len() != 3 {
		t.Fatalf("hits=%d keys=%d", hits.Load(), ks.Len())
	}
	// Unknown kids within a minute must not refetch.
	for range 10 {
		if _, err := ks.Lookup(ctx, "forged"); err == nil {
			t.Fatal("forged kid found")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("unknown kids caused %d fetches, want 1 total", hits.Load())
	}
	now = now.Add(61 * time.Second)
	_, _ = ks.Lookup(ctx, "forged")
	if hits.Load() != 2 {
		t.Fatalf("hits after a minute = %d, want 2", hits.Load())
	}

	// A failed refresh keeps the previous keys.
	fail.Store(true)
	if err := ks.Refresh(ctx); err == nil {
		t.Fatal("refresh against a 500 succeeded")
	}
	if _, err := ks.Lookup(ctx, "ec-1"); err != nil {
		t.Fatalf("keys lost after failed refresh: %v", err)
	}
}

func TestKeySetRun(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(jwksJSON(t))
	}))
	defer srv.Close()
	ks := NewRemoteKeySet(srv.URL, nil, discard())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ks.Run(ctx, 10*time.Millisecond); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for hits.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("periodic refresh did not run")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestParseJWKSRejectsBadKeys(t *testing.T) {
	shortRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	cases := map[string]string{
		"not json":        `{`,
		"empty":           `{"keys":[]}`,
		"only enc keys":   `{"keys":[{"kty":"RSA","kid":"a","use":"enc","n":"AQAB","e":"AQAB"}]}`,
		"short rsa":       `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(shortRSA.N.Bytes()) + `","e":"AQAB"}]}`,
		"bad base64":      `{"keys":[{"kty":"RSA","kid":"a","n":"***","e":"AQAB"}]}`,
		"unknown curve":   `{"keys":[{"kty":"EC","kid":"a","crv":"P-192","x":"AA","y":"AA"}]}`,
		"off-curve":       `{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"` + enc(make([]byte, 32)) + `","y":"` + enc(append(make([]byte, 31), 1)) + `"}]}`,
		"short ec":        `{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"AQ","y":"AQ"}]}`,
		"bad okp":         `{"keys":[{"kty":"OKP","kid":"a","crv":"X25519","x":"AA"}]}`,
		"short ed25519":   `{"keys":[{"kty":"OKP","kid":"a","crv":"Ed25519","x":"AAAA"}]}`,
		"symmetric":       `{"keys":[{"kty":"oct","kid":"a","k":"c2VjcmV0"}]}`,
		"huge exponent":   `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(testKeys.rsa.N.Bytes()) + `","e":"` + enc(make([]byte, 9)) + `"}]}`,
		"bad ec x b64":    `{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"***","y":"AA"}]}`,
		"bad rsa e b64":   `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(testKeys.rsa.N.Bytes()) + `","e":"***"}]}`,
		"bad ed25519 b64": `{"keys":[{"kty":"OKP","kid":"a","crv":"Ed25519","x":"***"}]}`,
	}
	for name, doc := range cases {
		if _, err := parseJWKS([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAPIKeys(t *testing.T) {
	s := NewAPIKeys([]config.APIKey{
		{ID: "acme", SHA256: HashKey("acme-secret")},
		{ID: "globex", SHA256: HashKey("globex-secret")},
	})
	if id, err := s.Verify("globex-secret"); err != nil || id != "globex" {
		t.Fatalf("Verify = %q, %v", id, err)
	}
	for _, bad := range []string{"", "acme", "acme-secret ", HashKey("acme-secret")} {
		if _, err := s.Verify(bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}

func TestMiddleware(t *testing.T) {
	ks := fileKeySet(t)
	a := NewAuthenticator(verifier(t, ks), NewAPIKeys([]config.APIKey{{ID: "acme", SHA256: HashKey("k1")}}))
	token := sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(nil))

	var gotSubject, gotMethod string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := middleware.InfoFrom(r.Context())
		gotSubject, gotMethod = i.Subject, i.AuthMethod
		w.WriteHeader(http.StatusNoContent)
	})
	cases := []struct {
		name, mode, authz, key string
		status                 int
		subject, challenge     string
	}{
		{"none passes anonymous", config.AuthNone, "", "", 204, "", ""},
		{"jwt ok", config.AuthJWT, "Bearer " + token, "", 204, "user-42", ""},
		{"jwt lowercase scheme", config.AuthJWT, "bearer " + token, "", 204, "user-42", ""},
		{"jwt missing", config.AuthJWT, "", "", 401, "", `Bearer realm="go-api-gateway"`},
		{"jwt basic scheme", config.AuthJWT, "Basic Zm9vOmJhcg==", "", 401, "", `Bearer realm="go-api-gateway"`},
		{"jwt invalid", config.AuthJWT, "Bearer abc.def.ghi", "", 401, "", `Bearer realm="go-api-gateway", error="invalid_token"`},
		{"jwt route ignores api key", config.AuthJWT, "", "k1", 401, "", `Bearer realm="go-api-gateway"`},
		{"api key ok", config.AuthAPIKey, "", "k1", 204, "acme", ""},
		{"api key wrong", config.AuthAPIKey, "", "k2", 401, "", ""},
		{"api key route ignores jwt", config.AuthAPIKey, "Bearer " + token, "", 401, "", ""},
		{"any with jwt", config.AuthAny, "Bearer " + token, "", 204, "user-42", ""},
		{"any with key", config.AuthAny, "", "k1", 204, "acme", ""},
		{"any with nothing", config.AuthAny, "", "", 401, "", `Bearer realm="go-api-gateway"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotSubject, gotMethod = "", ""
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.authz != "" {
				req.Header.Set("Authorization", tc.authz)
			}
			if tc.key != "" {
				req.Header.Set(HeaderAPIKey, tc.key)
			}
			req = req.WithContext(middleware.WithInfo(req.Context(), &middleware.Info{RequestID: "r1"}))
			rec := httptest.NewRecorder()
			a.Middleware(tc.mode)(next).ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.status, rec.Body)
			}
			if gotSubject != tc.subject {
				t.Errorf("subject = %q, want %q", gotSubject, tc.subject)
			}
			if tc.status == 204 && tc.subject != "" && gotMethod == "" {
				t.Error("auth method not recorded")
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != tc.challenge {
				t.Errorf("WWW-Authenticate = %q, want %q", got, tc.challenge)
			}
			if tc.status == 401 && !strings.Contains(rec.Body.String(), `"request_id":"r1"`) {
				t.Errorf("401 body lacks request id: %s", rec.Body)
			}
		})
	}
}
