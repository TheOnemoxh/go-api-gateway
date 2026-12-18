package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

// HeaderAPIKey carries API keys. The proxy strips it before forwarding.
const HeaderAPIKey = "X-API-Key" //nolint:gosec // a header name, not a credential

// Errors returned by the verifiers.
var (
	ErrNoCredentials = errors.New("missing credentials")
	ErrInvalidAPIKey = errors.New("invalid API key")
)

// JWTVerifier validates RS/PS/ES/EdDSA bearer tokens against a key set.
type JWTVerifier struct {
	keys   *KeySet
	parser *jwt.Parser
}

// NewJWTVerifier returns a verifier enforcing the configured issuer, audience,
// algorithms and clock leeway. Tokens must carry exp and sub.
func NewJWTVerifier(cfg config.JWT, keys *KeySet) *JWTVerifier {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(cfg.Algorithms),
		jwt.WithLeeway(cfg.Leeway.Std()),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	}
	if cfg.Issuer != "" {
		opts = append(opts, jwt.WithIssuer(cfg.Issuer))
	}
	if cfg.Audience != "" {
		opts = append(opts, jwt.WithAudience(cfg.Audience))
	}
	return &JWTVerifier{keys: keys, parser: jwt.NewParser(opts...)}
}

// Verify parses and validates token and returns its subject.
func (v *JWTVerifier) Verify(ctx context.Context, token string) (string, error) {
	claims := jwt.RegisteredClaims{}
	_, err := v.parser.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		key, err := v.keys.Lookup(ctx, kid)
		if err != nil {
			return nil, err
		}
		// A key pinned to one algorithm must not verify another (algorithm confusion).
		if key.alg != "" && key.alg != t.Method.Alg() {
			return nil, fmt.Errorf("key %q is for %s, token uses %s", kid, key.alg, t.Method.Alg())
		}
		return key.pub, nil
	})
	if err != nil {
		return "", err
	}
	if claims.Subject == "" {
		return "", errors.New("token has no subject")
	}
	return claims.Subject, nil
}

// APIKeys checks presented keys against stored SHA-256 digests.
type APIKeys struct {
	ids     []string
	digests [][]byte
}

// NewAPIKeys builds the store from validated config.
func NewAPIKeys(keys []config.APIKey) *APIKeys {
	s := &APIKeys{}
	for _, k := range keys {
		d, _ := hex.DecodeString(k.SHA256)
		s.ids = append(s.ids, k.ID)
		s.digests = append(s.digests, d)
	}
	return s
}

// Verify returns the ID of the key matching presented. Every stored digest is
// compared in constant time, so timing reveals neither which key matched nor how
// many bytes of a digest were right.
func (s *APIKeys) Verify(presented string) (string, error) {
	sum := sha256.Sum256([]byte(presented))
	match := -1
	for i, d := range s.digests {
		if subtle.ConstantTimeCompare(sum[:], d) == 1 {
			match = i
		}
	}
	if match < 0 {
		return "", ErrInvalidAPIKey
	}
	return s.ids[match], nil
}

// HashKey returns the hex SHA-256 of a key, the form stored in the config.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// Authenticator enforces a route's auth mode.
type Authenticator struct {
	jwt  *JWTVerifier // nil when JWT is not configured
	keys *APIKeys     // nil when no API keys are configured
}

// NewAuthenticator combines the configured verifiers. Either may be nil.
func NewAuthenticator(j *JWTVerifier, k *APIKeys) *Authenticator {
	return &Authenticator{jwt: j, keys: k}
}

// Middleware returns the guard for one route's auth mode.
func (a *Authenticator) Middleware(mode string) middleware.Middleware {
	return func(next http.Handler) http.Handler {
		if mode == config.AuthNone || mode == "" {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			subject, method, err := a.authenticate(r, mode)
			if err != nil {
				a.reject(w, r, mode, err)
				return
			}
			info := middleware.InfoFrom(r.Context())
			info.Subject = subject
			info.AuthMethod = method
			next.ServeHTTP(w, r)
		})
	}
}

func (a *Authenticator) authenticate(r *http.Request, mode string) (subject, method string, err error) {
	token, hasToken := bearer(r)
	key := r.Header.Get(HeaderAPIKey)

	if hasToken && a.jwt != nil && (mode == config.AuthJWT || mode == config.AuthAny) {
		sub, err := a.jwt.Verify(r.Context(), token)
		if err != nil {
			return "", "", err
		}
		return sub, "jwt", nil
	}
	if key != "" && a.keys != nil && (mode == config.AuthAPIKey || mode == config.AuthAny) {
		id, err := a.keys.Verify(key)
		if err != nil {
			return "", "", err
		}
		return id, "api_key", nil
	}
	return "", "", ErrNoCredentials
}

func (a *Authenticator) reject(w http.ResponseWriter, r *http.Request, mode string, err error) {
	if mode != config.AuthAPIKey {
		challenge := `Bearer realm="go-api-gateway"`
		if !errors.Is(err, ErrNoCredentials) && !errors.Is(err, ErrInvalidAPIKey) {
			challenge += `, error="invalid_token"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}
	msg := "authentication required"
	if !errors.Is(err, ErrNoCredentials) {
		msg = "invalid credentials"
	}
	middleware.WriteError(w, r, http.StatusUnauthorized, msg)
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}
