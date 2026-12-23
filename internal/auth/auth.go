package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

// Errors returned by the verifiers.
var (
	ErrNoCredentials = errors.New("missing credentials")
	ErrInvalidAPIKey = errors.New("invalid API key")
	ErrForbidden     = errors.New("missing required scope or role")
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

// Identity is an authenticated caller and what it may do.
type Identity struct {
	Subject string
	Method  string // "jwt" or "api_key"
	Scopes  []string
	Roles   []string
}

// tokenClaims reads scopes from either spelling in use: "scope" as one space-separated
// string (RFC 8693) or "scp" as a string or list.
type tokenClaims struct {
	jwt.RegisteredClaims
	Scope string           `json:"scope"`
	Scp   jwt.ClaimStrings `json:"scp"`
	Roles jwt.ClaimStrings `json:"roles"`
}

// Verify parses and validates token and returns the caller.
func (v *JWTVerifier) Verify(ctx context.Context, token string) (Identity, error) {
	claims := tokenClaims{}
	_, err := v.parser.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		keys, err := v.keys.Lookup(ctx, kid)
		if err != nil {
			return nil, err
		}
		var set jwt.VerificationKeySet
		for _, k := range keys {
			// A key pinned to one algorithm must not verify another (algorithm confusion).
			if k.alg == "" || k.alg == t.Method.Alg() {
				set.Keys = append(set.Keys, k.pub)
			}
		}
		if len(set.Keys) == 0 {
			return nil, fmt.Errorf("%w: key %q is not for %s", ErrUnknownKey, kid, t.Method.Alg())
		}
		return set, nil
	})
	if err != nil {
		return Identity{}, err
	}
	if claims.Subject == "" {
		return Identity{}, errors.New("token has no subject")
	}
	scopes := strings.Fields(claims.Scope)
	for _, s := range claims.Scp {
		scopes = append(scopes, strings.Fields(s)...)
	}
	return Identity{Subject: claims.Subject, Method: "jwt", Scopes: scopes, Roles: claims.Roles}, nil
}

// APIKeys checks presented keys against stored SHA-256 digests.
type APIKeys struct {
	callers []Identity
	digests [][]byte
}

// NewAPIKeys builds the store from validated config.
func NewAPIKeys(keys []config.APIKey) *APIKeys {
	s := &APIKeys{}
	for _, k := range keys {
		d, _ := hex.DecodeString(k.SHA256)
		s.callers = append(s.callers, Identity{Subject: k.ID, Method: "api_key", Scopes: k.Scopes, Roles: k.Roles})
		s.digests = append(s.digests, d)
	}
	return s
}

// Verify returns the caller whose key matches presented. Every stored digest is
// compared in constant time, so timing reveals neither which key matched nor how
// many bytes of a digest were right.
func (s *APIKeys) Verify(presented string) (Identity, error) {
	sum := sha256.Sum256([]byte(presented))
	match := -1
	for i, d := range s.digests {
		if subtle.ConstantTimeCompare(sum[:], d) == 1 {
			match = i
		}
	}
	if match < 0 {
		return Identity{}, ErrInvalidAPIKey
	}
	return s.callers[match], nil
}

// HashKey returns the hex SHA-256 of a key, the form stored in the config.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// Observer is told why a request was rejected. The reason comes from a fixed set.
type Observer func(route, reason string)

// Authenticator enforces each route's auth mode and required scopes and roles.
type Authenticator struct {
	jwt      *JWTVerifier // nil when JWT is not configured
	keys     *APIKeys     // nil when no API keys are configured
	logger   *slog.Logger
	observer Observer
}

// NewAuthenticator combines the configured verifiers. Either may be nil, and so may obs.
func NewAuthenticator(j *JWTVerifier, k *APIKeys, logger *slog.Logger, obs Observer) *Authenticator {
	return &Authenticator{jwt: j, keys: k, logger: logger, observer: obs}
}

// Middleware returns the guard for one route.
func (a *Authenticator) Middleware(route config.Route) middleware.Middleware {
	return func(next http.Handler) http.Handler {
		if route.Auth == config.AuthNone || route.Auth == "" {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := a.authenticate(r, route.Auth)
			if err != nil {
				a.reject(w, r, route, err)
				return
			}
			info := middleware.InfoFrom(r.Context())
			info.Subject = id.Subject
			info.AuthMethod = id.Method
			if !permitted(id, route.Require) {
				a.reject(w, r, route, ErrForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// permitted reports whether id has every required scope and one of the roles.
func permitted(id Identity, need config.Require) bool {
	for _, s := range need.Scopes {
		if !slices.Contains(id.Scopes, s) {
			return false
		}
	}
	return len(need.Roles) == 0 || slices.ContainsFunc(need.Roles, func(role string) bool {
		return slices.Contains(id.Roles, role)
	})
}

func (a *Authenticator) authenticate(r *http.Request, mode string) (Identity, error) {
	token, hasToken := bearer(r)
	key := r.Header.Get(middleware.HeaderAPIKey)

	if hasToken && a.jwt != nil && (mode == config.AuthJWT || mode == config.AuthAny) {
		return a.jwt.Verify(r.Context(), token)
	}
	if key != "" && a.keys != nil && (mode == config.AuthAPIKey || mode == config.AuthAny) {
		return a.keys.Verify(key)
	}
	return Identity{}, ErrNoCredentials
}

func (a *Authenticator) reject(w http.ResponseWriter, r *http.Request, route config.Route, err error) {
	reason := failureReason(err)
	if a.observer != nil {
		a.observer(route.Name, reason)
	}
	// The error names what was wrong with the token, never the token itself.
	a.logger.DebugContext(r.Context(), "request rejected by auth",
		slog.String("request_id", middleware.InfoFrom(r.Context()).RequestID),
		slog.String("route", route.Name), slog.String("reason", reason), slog.Any("error", err))

	status, msg, problem := http.StatusUnauthorized, "invalid credentials", ""
	switch {
	case errors.Is(err, ErrNoCredentials):
		msg = "authentication required"
	case errors.Is(err, ErrForbidden):
		status, msg, problem = http.StatusForbidden, "insufficient permissions", "insufficient_scope"
	case !errors.Is(err, ErrInvalidAPIKey):
		problem = "invalid_token"
	}
	if route.Auth != config.AuthAPIKey {
		challenge := `Bearer realm="go-api-gateway"`
		if problem != "" {
			challenge += `, error="` + problem + `"`
		}
		w.Header().Set("WWW-Authenticate", challenge)
	}
	middleware.WriteError(w, r, status, msg)
}

// failureReason maps an error to a metric label.
func failureReason(err error) string {
	switch {
	case errors.Is(err, ErrNoCredentials):
		return "missing"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrInvalidAPIKey):
		return "api_key"
	case errors.Is(err, ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, jwt.ErrTokenExpired):
		return "expired"
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return "signature"
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return "audience"
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return "issuer"
	default:
		return "invalid_token"
	}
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
