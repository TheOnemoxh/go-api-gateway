package auth

import (
	"bytes"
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
	"sync"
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
			id, err := v.Verify(ctx, tc.token)
			if tc.ok && (err != nil || id.Subject != "user-42") {
				t.Fatalf("want valid, got %+v err=%v", id, err)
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
		"exponent one":    `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(testKeys.rsa.N.Bytes()) + `","e":"AQ"}]}`,
		"even exponent":   `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(testKeys.rsa.N.Bytes()) + `","e":"BA"}]}`,
		"huge modulus":    `{"keys":[{"kty":"RSA","kid":"a","n":"` + enc(bytes.Repeat([]byte{0xff}, 1025)) + `","e":"AQAB"}]}`,
		"too many keys":   `{"keys":[` + strings.Repeat(`{"use":"enc"},`, 40) + `{"use":"enc"}]}`,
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
	if id, err := s.Verify("globex-secret"); err != nil || id.Subject != "globex" {
		t.Fatalf("Verify = %+v, %v", id, err)
	}
	for _, bad := range []string{"", "acme", "acme-secret ", HashKey("acme-secret")} {
		if _, err := s.Verify(bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
	}
}

func TestMiddleware(t *testing.T) {
	ks := fileKeySet(t)
	a := NewAuthenticator(verifier(t, ks), NewAPIKeys([]config.APIKey{{ID: "acme", SHA256: HashKey("k1")}}), discard(), nil)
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
				req.Header.Set(middleware.HeaderAPIKey, tc.key)
			}
			req = req.WithContext(middleware.WithInfo(req.Context(), &middleware.Info{RequestID: "r1"}))
			rec := httptest.NewRecorder()
			a.Middleware(config.Route{Name: "r", Auth: tc.mode})(next).ServeHTTP(rec, req)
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

func TestUnknownKidBurstMakesOneFetch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond) // long enough for every caller to queue up
		_, _ = w.Write(jwksJSON(t))
	}))
	defer srv.Close()
	ks := NewRemoteKeySet(srv.URL, nil, discard())

	// The caller that starts the fetch may hang up; the others still need the result.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ks.Lookup(gone, "rsa-1"); err != nil {
		t.Fatalf("shared fetch died with its first caller: %v", err)
	}
	ks.mu.Lock()
	ks.lastAttempt = time.Time{} // as if a minute had passed
	ks.mu.Unlock()
	hits.Store(0)

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { _, _ = ks.Lookup(context.Background(), "forged") })
	}
	wg.Wait()
	if hits.Load() != 1 {
		t.Fatalf("50 concurrent unknown kids caused %d fetches, want 1", hits.Load())
	}
}

func TestKeysWithoutOrWithRepeatedKid(t *testing.T) {
	other := mustEC(t)
	ec := func(kid string, k *ecdsa.PrivateKey) map[string]any {
		raw, err := k.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"kty": "EC", "crv": "P-256", "kid": kid, "x": enc(raw[1:33]), "y": enc(raw[33:])}
	}
	for _, kid := range []string{"", "same"} {
		doc, _ := json.Marshal(map[string]any{"keys": []any{ec(kid, testKeys.ec), ec(kid, other)}})
		ks := newKeySet(func(context.Context) ([]byte, error) { return doc, nil }, discard())
		loaded := 0
		ks.OnLoad = func(n int) { loaded = n }
		if err := ks.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
		if loaded != 2 {
			t.Fatalf("kid %q: loaded %d keys, want 2", kid, loaded)
		}
		for i, k := range []*ecdsa.PrivateKey{testKeys.ec, other} {
			if _, err := verifier(t, ks).Verify(context.Background(), sign(t, jwt.SigningMethodES256, kid, k, claims(nil))); err != nil {
				t.Errorf("kid %q, key %d: %v", kid, i, err)
			}
		}
	}
}

func TestRequiredScopesAndRoles(t *testing.T) {
	var reasons []string
	a := NewAuthenticator(verifier(t, fileKeySet(t)), NewAPIKeys([]config.APIKey{
		{ID: "reader", SHA256: HashKey("r"), Scopes: []string{"orders:read"}},
		{ID: "admin", SHA256: HashKey("a"), Scopes: []string{"orders:read", "orders:write"}, Roles: []string{"admin"}},
	}), discard(), func(route, reason string) { reasons = append(reasons, route+":"+reason) })
	token := func(extra map[string]any) string {
		return sign(t, jwt.SigningMethodRS256, "rsa-1", testKeys.rsa, claims(func(c jwt.MapClaims) {
			for k, v := range extra {
				c[k] = v
			}
		}))
	}
	need := config.Require{Scopes: []string{"orders:read", "orders:write"}, Roles: []string{"admin", "ops"}}
	cases := []struct {
		name, bearer, key string
		want              int
	}{
		{"scope string", token(map[string]any{"scope": "orders:read orders:write", "roles": []string{"ops"}}), "", 204},
		{"scp list", token(map[string]any{"scp": []string{"orders:read", "orders:write"}, "roles": []string{"admin"}}), "", 204},
		{"one scope missing", token(map[string]any{"scope": "orders:read", "roles": []string{"admin"}}), "", 403},
		{"role missing", token(map[string]any{"scope": "orders:read orders:write"}), "", 403},
		{"scope prefix is not a match", token(map[string]any{"scope": "orders:read orders:write2", "roles": []string{"ops"}}), "", 403},
		{"api key without rights", "", "r", 403},
		{"api key with rights", "", "a", 204},
	}
	h := a.Middleware(config.Route{Name: "orders", Auth: config.AuthAny, Require: need})(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		if tc.key != "" {
			req.Header.Set(middleware.HeaderAPIKey, tc.key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.want)
		}
		if tc.want == 403 && !strings.Contains(rec.Header().Get("WWW-Authenticate"), "insufficient_scope") {
			t.Errorf("%s: challenge %q", tc.name, rec.Header().Get("WWW-Authenticate"))
		}
	}
	if len(reasons) != 4 || reasons[0] != "orders:forbidden" {
		t.Errorf("observed %v, want 4 orders:forbidden", reasons)
	}
}

func TestFailureReasons(t *testing.T) {
	v := verifier(t, fileKeySet(t))
	tok := func(kid string, mut func(jwt.MapClaims)) string {
		return sign(t, jwt.SigningMethodRS256, kid, testKeys.rsa, claims(mut))
	}
	good := tok("rsa-1", nil)
	for want, token := range map[string]string{
		"expired":       tok("rsa-1", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }),
		"audience":      tok("rsa-1", func(c jwt.MapClaims) { c["aud"] = "other" }),
		"issuer":        tok("rsa-1", func(c jwt.MapClaims) { c["iss"] = "evil" }),
		"unknown_key":   tok("nope", nil),
		"signature":     good[:strings.LastIndex(good, ".")+1] + strings.Repeat("A", 342),
		"invalid_token": "garbage",
	} {
		_, err := v.Verify(context.Background(), token)
		if got := failureReason(err); got != want {
			t.Errorf("reason = %q, want %q (%v)", got, want, err)
		}
	}
}

func FuzzParseJWKS(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"},{"kty":"OKP","crv":"Ed25519","x":"AA"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := parseJWKS(data)
		if err == nil && len(keys) == 0 {
			t.Fatal("no keys and no error")
		}
	})
}
