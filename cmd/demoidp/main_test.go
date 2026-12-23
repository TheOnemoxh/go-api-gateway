package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/auth"
	"github.com/TheOnemoxh/go-api-gateway/internal/config"
)

// The gateway's own verifier must accept what the demo IdP issues.
func TestTokensVerifyAgainstGatewayAuth(t *testing.T) {
	idp, err := NewIDP("https://auth.demo.local", "go-api-gateway", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(idp.Handler())
	defer srv.Close()

	resp, err := http.PostForm(srv.URL+"/token", url.Values{"sub": {"alice"}})
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || body.ExpiresIn != 60 {
		t.Fatalf("token response %d %+v", resp.StatusCode, body)
	}

	ks := auth.NewRemoteKeySet(srv.URL+"/.well-known/jwks.json", nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := ks.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	v := auth.NewJWTVerifier(config.JWT{
		Issuer: "https://auth.demo.local", Audience: "go-api-gateway",
		Algorithms: []string{"ES256"}, Leeway: config.Duration(time.Second),
	}, ks)
	id, err := v.Verify(context.Background(), body.AccessToken)
	if err != nil || id.Subject != "alice" {
		t.Fatalf("Verify = %+v, %v", id, err)
	}
}

func TestTokenEndpointValidation(t *testing.T) {
	idp, _ := NewIDP("i", "a", time.Minute)
	h := idp.Handler()
	for _, tc := range []struct {
		body string
		want int
	}{{"", 200}, {"sub=bob%40example.com", 200}, {"sub=" + strings.Repeat("x", 65), 400}, {"sub=a%20b", 400}} {
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("body %q: status %d, want %d", tc.body, rec.Code, tc.want)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("healthz %d", rec.Code)
	}
}
