// Package secretref is THE grammar for a secret reference (F9.1).
//
// A ref names a secret on a backend:
//
//	<backend>:<path>[#<field>]    vault:kv/data/ci/gitlab#token
//	<path>                        gitlab-token   (= local:gitlab-token)
//
// The backend prefix is part of the AUTHORITY, not decoration: a policy grant
// for local:x must never authorise vault:x, or a local secret named like a Vault
// path could satisfy a Vault grant (and the reverse). Every comparison between
// refs therefore happens on the Canonical form, which is a plain string, so
// existing exact-match code (grant matching, egress inject rules, the consumer
// index) keeps working unchanged.
//
// Canonical form keeps a local ref BARE ("local:x" -> "x"). That is deliberate:
// everything stored, granted and traced before F9.1 used bare refs, and they
// must keep resolving and comparing exactly as before.
//
// The package is a leaf (no internal imports) so both internal/policy and
// internal/broker can use it without a cycle.
package secretref

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Local is the name of the built-in local encrypted vault backend (F5.6).
const Local = "local"

// ErrInvalid is wrapped by every parse/validation error.
var ErrInvalid = errors.New("invalid secret ref")

// MaxLen bounds a whole ref. It matches the F5.6 local ref limit.
const MaxLen = 256

var (
	backendRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	fieldRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// Ref is a parsed secret reference.
type Ref struct {
	// Backend is the registered backend name; "local" for a bare ref.
	Backend string
	// Path addresses the secret within the backend.
	Path string
	// Field selects one key of a multi-field secret; empty means the whole value.
	Field string
}

// IsLocal reports whether the ref addresses the built-in local vault.
func (r Ref) IsLocal() bool { return r.Backend == Local }

// BackendRef is the string handed to the backend itself: the path, plus
// "#field" when a field is selected. It never carries the backend prefix.
func (r Ref) BackendRef() string {
	if r.Field != "" {
		return r.Path + "#" + r.Field
	}
	return r.Path
}

// String renders the canonical form: bare for local, "<backend>:<path>[#field]"
// otherwise.
func (r Ref) String() string {
	if r.IsLocal() {
		return r.BackendRef()
	}
	return r.Backend + ":" + r.BackendRef()
}

// Parse parses s strictly. It rejects rather than normalises: a ref that would
// need fixing up is a ref whose author meant something else.
func Parse(s string) (Ref, error) {
	if s == "" {
		return Ref{}, fmt.Errorf("%w: ref is empty", ErrInvalid)
	}
	if len(s) > MaxLen {
		return Ref{}, fmt.Errorf("%w: ref too long (%d bytes, limit %d)", ErrInvalid, len(s), MaxLen)
	}
	var r Ref
	rest := s
	if i := strings.IndexByte(s, ':'); i >= 0 {
		r.Backend, rest = s[:i], s[i+1:]
		if r.Backend == "" {
			return Ref{}, fmt.Errorf("%w: ref %q has an empty backend before ':'", ErrInvalid, s)
		}
		if !backendRe.MatchString(r.Backend) {
			return Ref{}, fmt.Errorf("%w: ref %q has an invalid backend name %q (want lowercase letters, digits and '-', starting with a letter, at most 31 chars)", ErrInvalid, s, r.Backend)
		}
		if rest == "" {
			return Ref{}, fmt.Errorf("%w: ref %q has an empty path after ':'", ErrInvalid, s)
		}
		if strings.ContainsRune(rest, ':') {
			return Ref{}, fmt.Errorf("%w: ref %q has more than one ':'", ErrInvalid, s)
		}
	} else {
		r.Backend = Local
	}
	if n := strings.Count(rest, "#"); n > 1 {
		return Ref{}, fmt.Errorf("%w: ref %q has more than one '#'", ErrInvalid, s)
	} else if n == 1 {
		i := strings.IndexByte(rest, '#')
		rest, r.Field = rest[:i], rest[i+1:]
		if !fieldRe.MatchString(r.Field) {
			return Ref{}, fmt.Errorf("%w: ref %q has an invalid field %q (want 1-64 of alnum . _ -)", ErrInvalid, s, r.Field)
		}
	}
	if err := ValidatePath(rest); err != nil {
		return Ref{}, err
	}
	r.Path = rest
	if r.IsLocal() && r.Field != "" {
		return Ref{}, fmt.Errorf("%w: ref %q selects a field, but a local secret has a single value", ErrInvalid, s)
	}
	return r, nil
}

// Canonical returns the canonical string for s ("local:x" -> "x"), or an error
// if s does not parse.
func Canonical(s string) (string, error) {
	r, err := Parse(s)
	if err != nil {
		return "", err
	}
	return r.String(), nil
}

// CanonicalOrSelf returns the canonical form of s, or s unchanged when it does
// not parse. Use it where refs are compared: a legacy local ref (one the
// current rule refuses) still compares by its exact string.
func CanonicalOrSelf(s string) string {
	if c, err := Canonical(s); err == nil {
		return c
	}
	return s
}

// ValidatePath is the rule for the path part of a ref, and therefore for a
// local vault ref (F5.6). A path is a NAME, not a filesystem path: no "..", no
// "." segment, no leading/trailing or doubled '/', and only alnum . _ - / @.
func ValidatePath(p string) error {
	if p == "" {
		return fmt.Errorf("%w: ref is empty", ErrInvalid)
	}
	if len(p) > MaxLen {
		return fmt.Errorf("%w: ref too long", ErrInvalid)
	}
	for _, c := range p {
		ok := c == '-' || c == '_' || c == '.' || c == '/' || c == '@' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			return fmt.Errorf("%w: ref %q has an invalid character (allowed: alnum . _ - / @)", ErrInvalid, p)
		}
	}
	if strings.Contains(p, "..") {
		return fmt.Errorf("%w: ref %q contains ..", ErrInvalid, p)
	}
	// A leading slash makes a name look absolute, a trailing slash makes the last
	// segment empty, and an empty interior segment normalises differently in
	// different URL parsers — each turns a name back into something path-shaped.
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: ref %q must not start with '/' — a ref is a name, not a path", ErrInvalid, p)
	}
	if strings.HasSuffix(p, "/") {
		return fmt.Errorf("%w: ref %q must not end with '/'", ErrInvalid, p)
	}
	if strings.Contains(p, "//") {
		return fmt.Errorf("%w: ref %q must not contain an empty segment", ErrInvalid, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." {
			return fmt.Errorf("%w: ref %q contains a %q path segment — a ref is a name, not a path", ErrInvalid, p, seg)
		}
	}
	return nil
}
