package httplog

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// ctxKeyRequestID is the context key for the per-request ID. It is a
// zero-size struct so the key cannot collide with any other package's
// context key (only this package can construct a value of this type).
type ctxKeyRequestID struct{}

// ctxKeyLogger is the context key for the per-request *slog.Logger. The
// logger is pre-populated with request_id so handlers calling
// FromContext(r.Context()).Info(...) automatically emit correlated logs.
type ctxKeyLogger struct{}

// requestIDHeader is the canonical HTTP header carrying the request ID.
// We accept any incoming value (idempotent retries reuse the same ID) and
// echo it on the response so clients can correlate logs across hops.
const requestIDHeader = "X-Request-Id"

// RequestID extracts the request ID stashed in ctx, or "" if none. Useful
// for handlers that want to thread the ID into upstream calls.
func RequestID(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID{}).(string); ok {
		return v
	}
	return ""
}

// FromContext returns the request-scoped logger, or slog.Default() if the
// context was not enriched (e.g. handlers reached without going through
// the middleware chain — typically tests or background goroutines).
func FromContext(ctx context.Context) *slog.Logger {
	if v, ok := ctx.Value(ctxKeyLogger{}).(*slog.Logger); ok && v != nil {
		return v
	}
	return slog.Default()
}

// newRequestID returns a base64url-encoded 128-bit random ID. Short enough
// to fit cleanly in log lines, long enough that collisions across the
// lifetime of any single VM are negligible.
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure on Linux means the kernel RNG is broken;
		// fall back to a time-based ID so logging keeps working. Any
		// duplication risk is acceptable next to "logging silently drops".
		return "rng-fallback-" + time.Now().UTC().Format("20060102T150405.000000000")
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// RequestIDMiddleware injects a request ID into the request context and
// echoes it on the response header. If the inbound request already carries
// X-Request-Id, that value is propagated unchanged so callers (the LB, the
// retry layer, an upstream service) can correlate logs end-to-end.
//
// The middleware also stashes a request-scoped *slog.Logger on the context
// with the request_id pre-populated, so handler code can do
//
//	httplog.FromContext(ctx).Info("about to do thing", "thing", x)
//
// without remembering to add request_id manually.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(requestIDHeader)
		if id == "" {
			id = newRequestID()
		}
		w.Header().Set(requestIDHeader, id)

		logger := slog.Default().With("request_id", id)

		ctx := r.Context()
		ctx = context.WithValue(ctx, ctxKeyRequestID{}, id)
		ctx = context.WithValue(ctx, ctxKeyLogger{}, logger)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// statusRecorder wraps http.ResponseWriter to capture the status code and
// byte count for the access log. WriteHeader is the only hook we need —
// Write implicitly writes 200 if WriteHeader hasn't been called yet, so we
// initialise status to 200 and let WriteHeader override.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

// Hijack forwards to the underlying ResponseWriter so protocol upgrades
// (WebSocket) work through this middleware.
//
// This is not optional plumbing. Embedding http.ResponseWriter gives this
// type only the interface's method set, so *statusRecorder does not satisfy
// http.Hijacker even when the writer underneath does. httputil.ReverseProxy
// type-asserts http.Hijacker before switching protocols and fails the
// request when the assertion misses:
//
//	can't switch protocols using non-Hijacker ResponseWriter type *httplog.statusRecorder
//
// which surfaces to the browser as a 502 on every WebSocket handshake.
//
// After a successful hijack the caller owns the connection and writes to it
// directly, so neither Write nor WriteHeader runs again. Record 101 here so
// the access log reports the upgrade instead of the misleading 200 the
// recorder was initialised with; bytes stay at whatever was written before
// the hijack, since post-hijack traffic is invisible to this layer.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("httplog: underlying %T does not implement http.Hijacker", s.ResponseWriter)
	}
	s.status = http.StatusSwitchingProtocols
	return hj.Hijack()
}

// Flush forwards to the underlying ResponseWriter so streaming responses
// reach the client as they are produced.
//
// Same method-set problem as Hijack: without this, *statusRecorder does not
// satisfy http.Flusher, and the proxy's FlushInterval = -1 ("flush after
// every write", chosen precisely for SSE and chunked upstreams) has nothing
// to call. Streaming still completes, but the client receives it buffered
// rather than incrementally, which is invisible in tests and obvious to a
// user watching a live log or token stream.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap exposes the wrapped writer to http.ResponseController, which is how
// newer standard-library code reaches Flush/SetWriteDeadline through
// middleware wrappers. Keeps this recorder transparent to that path as well
// as to the direct type assertions above.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// AccessLogMiddleware emits one structured log line per request at request
// end. Fields: method, path, status, duration_ms, bytes_out, remote_addr,
// request_id. The user_id field is intentionally absent at this layer — a
// future unit can stash a user ID on the context (similar to request_id)
// and the access log would pick it up automatically. The hook lives here
// but no setter is exposed yet; emit nothing rather than emit a wrong/zero
// value.
func AccessLogMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		dur := time.Since(start)

		FromContext(r.Context()).Info("http_request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", dur.Milliseconds(),
			"bytes_out", rec.bytes,
			"remote_addr", clientIP(r),
		)
	})
}

// HSTSMiddleware sets Strict-Transport-Security on every response.
// max-age=63072000 (two years) with includeSubDomains is the value
// expected by the HSTS preload list; adding the proxy's apex domain to the
// preload list is a future operational step (see U10's runbook). The
// header is safe to set for HTTP responses too — browsers ignore it over
// plaintext per RFC 6797 §7.2.
func HSTSMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		next.ServeHTTP(w, r)
	})
}

// TrustedClientIPMiddleware replaces r.RemoteAddr with the address in the
// named header, for deployments where a trusted proxy terminates the
// client's connection and reports the real address that way (Fly-Client-IP
// on Fly.io). It must be the outermost middleware: everything after it —
// the access log, the per-IP rate limiters, the session's recorded
// address, the X-Forwarded-For sent upstream — reads RemoteAddr.
//
// Without it, every request behind such a proxy appears to come from the
// proxy itself, and the per-IP rate limits become one shared bucket for
// all users.
//
// A request with no header, or one that is not a single IP address, keeps
// its TCP peer address (health checks arrive this way). An empty header
// name returns next unchanged.
func TrustedClientIPMiddleware(header string, next http.Handler) http.Handler {
	if header == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if addr, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(header))); err == nil {
			// Shallow copy so the caller's request is not mutated. The
			// port is unknown; "0" keeps RemoteAddr in host:port form.
			r2 := *r
			r2.RemoteAddr = net.JoinHostPort(addr.Unmap().String(), "0")
			r = &r2
		}
		next.ServeHTTP(w, r)
	})
}

// clientIP strips the port suffix from r.RemoteAddr and returns just the
// host portion. Forwarding headers are not consulted here: behind a
// trusted proxy, TrustedClientIPMiddleware has already put the real
// address in RemoteAddr.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		// RemoteAddr without a port (rare; httptest does this) — use it
		// verbatim rather than dropping the field.
		return r.RemoteAddr
	}
	return host
}

// ClientIP is exported for the rate-limit middleware (same file's
// package) and any future caller that needs the same IP rule.
func ClientIP(r *http.Request) string { return clientIP(r) }
