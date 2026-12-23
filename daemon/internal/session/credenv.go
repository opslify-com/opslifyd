package session

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// F9.3 — dynamic credentials (Vault database engine) injected as env into the
// execs the policy's cred_env names, and no others.
//
// HONEST LIMIT: the credential is visible to the process it is injected into
// (and so to an agent that reads that process's /proc/<pid>/environ). It is
// acceptable only because it is per-session, scoped by the Vault role, leased
// on the first exec that needs it and revoked when the session ends. It is
// scrubbed from the session's trace by a literal redactor.

const maxDBRefreshMargin = 5 * time.Minute

type leasedCred struct {
	fields map[string]string
	lease  broker.Lease
}

func (c *leasedCred) fresh(now time.Time) bool {
	margin := min(c.lease.TTL()/3, maxDBRefreshMargin)
	return now.Before(c.lease.ExpiresAt.Add(-margin))
}

// execCredEnv returns the env entries (and the refs they came from) for argv.
func (m *Manager) execCredEnv(ctx context.Context, id string, rec *trace.Recorder, argv []string) ([]string, []string, error) {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return nil, nil, nil
	}
	rules := s.policy.CredEnv
	grants := s.policy.Creds
	lm := m.leases
	m.mu.Unlock()

	matched := policy.MatchCredEnv(rules, argv)
	if len(matched) == 0 {
		return nil, nil, nil
	}
	if lm == nil {
		return nil, nil, fmt.Errorf("%w: policy cred_env names %s for this command, but no secret backend can lease it", ErrCredUnavailable, matched[0].Ref)
	}
	var env, refs []string
	for _, rule := range matched {
		dyn, err := lm.IsDynamic(ctx, rule.Ref)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %s: %v", ErrCredUnavailable, rule.Ref, err)
		}
		if !dyn {
			// A durable secret in a process env is exactly what the broker exists to
			// avoid; cred_env is only for credentials that die with the session.
			return nil, nil, fmt.Errorf("%w: cred_env only injects leased dynamic credentials; %s is a stored secret", ErrCredUnavailable, rule.Ref)
		}
		fields, err := s.leased(ctx, lm, rec, grants, rule.Ref)
		if err != nil {
			reason := broker.ReasonOf(err)
			if reason == "" {
				reason = "unavailable"
			}
			return nil, nil, fmt.Errorf("%w: %s (%s): %v", ErrCredUnavailable, rule.Ref, reason, err)
		}
		names := make([]string, 0, len(rule.Env))
		for field := range rule.Env {
			names = append(names, field)
		}
		sort.Strings(names)
		for _, field := range names {
			v, ok := fields[field]
			if !ok {
				have := make([]string, 0, len(fields))
				for k := range fields {
					have = append(have, k)
				}
				sort.Strings(have)
				return nil, nil, fmt.Errorf("%w: %s has no field %q (fields: %s)", ErrCredUnavailable, rule.Ref, field, strings.Join(have, ", "))
			}
			env = append(env, rule.Env[field]+"="+v)
		}
		refs = append(refs, rule.Ref)
	}
	return env, refs, nil
}

// leased returns the session's cached credential for ref, leasing (or
// re-leasing near expiry, revoking the replaced lease) as needed.
func (s *Session) leased(ctx context.Context, lm *broker.LeaseManager, rec *trace.Recorder, grants []policy.Cred, ref string) (map[string]string, error) {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	if c, ok := s.dbCreds[ref]; ok && c.fresh(time.Now()) {
		return c.fields, nil
	}
	value, l, err := lm.Acquire(ctx, rec, s.ID, grants, ref)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	fields := map[string]string{}
	if json.Unmarshal(value, &raw) == nil {
		for k, v := range raw {
			if str, ok := v.(string); ok {
				fields[k] = str
			}
		}
	} else if strings.Contains(ref, "#") && len(value) > 0 {
		// The ref selected one field, which the backend already extracted
		// (F9.4: #service_account_token). It is kept under the empty key.
		fields[""] = string(value)
	} else {
		broker.Zeroize(value)
		lm.Release(ctx, rec, l)
		return nil, fmt.Errorf("leased credential is not a JSON object")
	}
	broker.Zeroize(value)
	for _, v := range fields {
		if s.literals != nil {
			s.literals.Add(v)
		}
	}
	if s.dbCreds == nil {
		s.dbCreds = map[string]*leasedCred{}
	}
	old, hadOld := s.dbCreds[ref]
	s.dbCreds[ref] = &leasedCred{fields: fields, lease: l}
	if hadOld {
		lm.Release(ctx, rec, old.lease)
	}
	return fields, nil
}

// dropDBCreds forgets the cached credentials at teardown (the leases
// themselves are revoked by the lease manager).
func (s *Session) dropDBCreds() {
	s.dbMu.Lock()
	defer s.dbMu.Unlock()
	for k, c := range s.dbCreds {
		for f := range c.fields {
			c.fields[f] = ""
		}
		delete(s.dbCreds, k)
	}
}
