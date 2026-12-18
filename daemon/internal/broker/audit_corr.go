package broker

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
)

// F9.5 — audit correlation. Every credential use should be provable from two
// independent records: the opslify trace (which session, which rule) and the
// external backend's own audit log (which identity read which path). Two
// things join them:
//
//   - the backend's request id, recorded in cred.resolve (backend_request_id);
//   - the opslify session id, sent on every backend request of that session as
//     the X-Opslify-Session header, so the backend side can be filtered by
//     session. It travels in the request's context, never in client state, so
//     concurrent sessions cannot cross-label each other's requests.

type sessionKey struct{}

// sessionIDPattern bounds what may be sent as a header value.
var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// WithSessionID returns ctx labelled with the session a backend request is
// made for. An empty id removes the label (a daemon-level request such as a
// login belongs to no session).
func WithSessionID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, sessionKey{}, id)
}

// SessionIDFrom returns the session label of ctx, or "" when there is none or
// it is not a well-formed session id.
func SessionIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(sessionKey{}).(string)
	if !sessionIDPattern.MatchString(id) {
		return ""
	}
	return id
}

// accessorKeyLabel domain-separates the accessor HMAC key from every other use
// of the daemon identity.
const accessorKeyLabel = "opslify/vault-accessor-hmac/v1"

// DeriveAccessorKey derives the key that hashes a backend token accessor for
// the trace, from the daemon identity seed. The same daemon always derives the
// same key, so one accessor correlates across events and sessions; nobody
// without the identity can invert it back to an accessor that could look up
// or revoke the daemon's token.
func DeriveAccessorKey(identitySeed []byte) []byte {
	m := hmac.New(sha256.New, identitySeed)
	m.Write([]byte(accessorKeyLabel))
	return m.Sum(nil)
}

// SetAccessorKey sets the key used for vault_accessor_hmac. Without one the
// field is omitted: an accessor is never recorded unhashed.
func (b *Broker) SetAccessorKey(key []byte) {
	if b != nil {
		b.accessorKey = append([]byte(nil), key...)
	}
}

func (b *Broker) accessorHMAC(accessor string) string {
	if accessor == "" || len(b.accessorKey) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, b.accessorKey)
	m.Write([]byte(accessor))
	return "hmac-sha256:" + hex.EncodeToString(m.Sum(nil))
}

// correlationFields adds the F9.5 fields of an external-backend resolve to an
// audit payload. A local-vault resolve gets none, so its event is unchanged.
func (b *Broker) correlationFields(payload map[string]any, meta SecretMeta) {
	if meta.Backend == "" {
		return
	}
	payload["backend"] = meta.Backend
	if meta.Mount != "" {
		payload["mount"] = meta.Mount
	}
	if meta.Path != "" {
		payload["path"] = meta.Path
	}
	if h := b.accessorHMAC(meta.TokenAccessor); h != "" {
		payload["vault_accessor_hmac"] = h
	}
}
