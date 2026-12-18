package broker

import (
	"context"
	"errors"
	"time"
)

// F9.1/F9.2 — the contract an EXTERNAL backend (Vault, OpenBao, later cloud
// secret managers) offers beyond SecretBackend: typed failure reasons, health,
// a step-by-step connectivity test, and a credential-free description. None of
// these types can carry a token, secret-id or value.

// Typed reasons an external resolve fails for. They appear in the
// `cred.resolve{success:false, reason}` trace event and in the exec error, so an
// operator can tell a sealed Vault from a revoked token from a missing field.
const (
	ReasonSealed           = "sealed"
	ReasonUnreachable      = "unreachable"
	ReasonPermissionDenied = "permission_denied"
	ReasonNotFound         = "not_found"
	ReasonTokenExpired     = "token_expired"
	ReasonAuthFailed       = "auth_failed"
	ReasonFieldMissing     = "field_missing"
	ReasonStandby          = "standby"
	ReasonUnsupported      = "unsupported"
	ReasonBackendError     = "backend_error"
)

// ResolveError is a backend failure with a typed reason. It wraps the
// underlying error so errors.Is(err, ErrNotFound) keeps working.
type ResolveError struct {
	Reason string
	Err    error
}

func (e *ResolveError) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *ResolveError) Unwrap() error { return e.Err }

// ReasonOf returns the typed reason carried by err, or "" when there is none.
func ReasonOf(err error) string {
	var re *ResolveError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

// Health states reported by `opslify backend ls`.
const (
	HealthOK            = "ok"
	HealthDegraded      = "degraded"
	HealthSealed        = "sealed"
	HealthStandby       = "standby"
	HealthUnreachable   = "unreachable"
	HealthAuthFailed    = "auth_failed"
	HealthUninitialized = "uninitialized"
)

// BackendHealth is a point-in-time health report. TokenExpiresAt is zero when
// there is no token or it does not expire. It never carries the token.
type BackendHealth struct {
	Status         string    `json:"status"`
	Detail         string    `json:"detail,omitempty"`
	TokenExpiresAt time.Time `json:"token_expires_at,omitempty"`
	CheckedAt      time.Time `json:"checked_at"`
}

// TestStep is one step of `opslify backend test`: reach, login, lookup.
type TestStep struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// BackendDescription is the credential-free face of an external backend.
type BackendDescription struct {
	Address     string `json:"address"`
	Namespace   string `json:"namespace,omitempty"`
	AuthMethod  string `json:"auth_method"`
	StaticToken bool   `json:"static_token,omitempty"`
}

// ExternalBackend is implemented by every non-local backend.
type ExternalBackend interface {
	SecretBackend
	Describe() BackendDescription
	// Health is cheap: reachability plus the cached token state. It does not
	// log in.
	Health(ctx context.Context) BackendHealth
	// Test runs every step (reach, authenticate, look up its own token) and
	// reports which failed. It may log in.
	Test(ctx context.Context) []TestStep
	// Close stops background renewal and drops the token.
	Close()
}
