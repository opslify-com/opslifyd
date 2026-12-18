package trace

import (
	"sort"
	"strings"
	"sync"
)

// LiteralMarker replaces a registered literal in a trace payload.
const LiteralMarker = "[REDACTED:leased-credential]"

// minLiteral is the shortest value worth scrubbing; shorter strings would
// redact ordinary text.
const minLiteral = 6

// LiteralRedactor scrubs exact values registered at run time — F9.3 leased
// credentials injected into an exec's environment — and then applies the
// inner (pattern) redactor. Literals run first so a pattern pass cannot
// partially rewrite a credential into a form the literal no longer matches.
// One instance belongs to one session.
type LiteralRedactor struct {
	inner Redactor
	mu    sync.RWMutex
	lits  []string // longest first, so a value containing another is scrubbed whole
}

// NewLiteralRedactor wraps inner (nil = no pattern redaction).
func NewLiteralRedactor(inner Redactor) *LiteralRedactor {
	if inner == nil {
		inner = NoopRedactor{}
	}
	return &LiteralRedactor{inner: inner}
}

// Add registers a value to scrub from every later event.
func (r *LiteralRedactor) Add(v string) {
	if len(v) < minLiteral {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, l := range r.lits {
		if l == v {
			return
		}
	}
	r.lits = append(r.lits, v)
	sort.Slice(r.lits, func(i, j int) bool { return len(r.lits[i]) > len(r.lits[j]) })
}

// Redact implements Redactor.
func (r *LiteralRedactor) Redact(t EventType, payload map[string]any) map[string]any {
	r.mu.RLock()
	lits := r.lits
	r.mu.RUnlock()
	if len(lits) > 0 && payload != nil {
		payload = scrubLiterals(payload, lits).(map[string]any)
	}
	return r.inner.Redact(t, payload)
}

func scrubLiterals(v any, lits []string) any {
	switch t := v.(type) {
	case string:
		for _, l := range lits {
			if strings.Contains(t, l) {
				t = strings.ReplaceAll(t, l, LiteralMarker)
			}
		}
		return t
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = scrubLiterals(s, lits).(string)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = scrubLiterals(e, lits)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = scrubLiterals(e, lits)
		}
		return out
	case []byte:
		return []byte(scrubLiterals(string(t), lits).(string))
	default:
		return v
	}
}
