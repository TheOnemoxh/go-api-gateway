package proxy

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/TheOnemoxh/go-api-gateway/internal/config"
	"github.com/TheOnemoxh/go-api-gateway/internal/middleware"
)

// defaultCORSHeaders are the request headers allowed when a route does not list any.
var defaultCORSHeaders = []string{"Authorization", "Content-Type", middleware.HeaderAPIKey}

// isPreflight reports whether r is a browser asking permission for a cross-origin call.
func isPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Origin") != "" &&
		r.Header.Get("Access-Control-Request-Method") != ""
}

// setCORS adds the response headers that let the request's origin read the response.
// It reports whether the origin is allowed.
func setCORS(h http.Header, c *config.CORS, origin string) bool {
	h.Add("Vary", "Origin")
	switch {
	case origin == "":
		return false
	case slices.Contains(c.AllowedOrigins, origin):
		h.Set("Access-Control-Allow-Origin", origin)
	case slices.Contains(c.AllowedOrigins, "*"):
		h.Set("Access-Control-Allow-Origin", "*")
	default:
		return false
	}
	if c.AllowCredentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	if len(c.ExposedHeaders) > 0 {
		h.Set("Access-Control-Expose-Headers", strings.Join(c.ExposedHeaders, ", "))
	}
	return true
}

// answerPreflight replies for the upstream. A refused origin gets a 204 without the
// allow headers, which is how browsers are told no.
func answerPreflight(w http.ResponseWriter, r *http.Request, c *config.CORS) {
	h := w.Header()
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	if setCORS(h, c, r.Header.Get("Origin")) {
		allowed := c.AllowedHeaders
		if len(allowed) == 0 {
			allowed = defaultCORSHeaders
		}
		h.Set("Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"))
		h.Set("Access-Control-Allow-Headers", strings.Join(allowed, ", "))
		h.Set("Access-Control-Max-Age", strconv.Itoa(int(c.MaxAge.Std().Seconds())))
	}
	w.WriteHeader(http.StatusNoContent)
}

// editResponse applies the route's response policy to an upstream response.
func editResponse(resp *http.Response, route config.Route) {
	if route.CORS != nil {
		// The gateway answers for CORS; a second copy from the upstream would be invalid.
		for name := range resp.Header {
			if strings.HasPrefix(name, "Access-Control-") {
				resp.Header.Del(name)
			}
		}
	}
	for _, name := range route.ResponseHeaders.Remove {
		resp.Header.Del(name)
	}
	for name, value := range route.ResponseHeaders.Set {
		resp.Header.Set(name, value)
	}
	if route.MaskUpstreamErrors && resp.StatusCode >= http.StatusInternalServerError {
		maskBody(resp)
	}
}

// maskBody swaps an upstream error body, which may hold a stack trace, for the
// gateway's own error format. The status code is kept.
func maskBody(resp *http.Response) {
	_ = resp.Body.Close()
	body := middleware.ErrorBody(resp.Request.Context(), "upstream error")
	for _, name := range []string{"Content-Encoding", "Etag", "Last-Modified", "Trailer"} {
		resp.Header.Del(name)
	}
	resp.Trailer = nil
	resp.Header.Set("Content-Type", "application/json")
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if resp.Request.Method == http.MethodHead {
		resp.Body = http.NoBody
	}
}
