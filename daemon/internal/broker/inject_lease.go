package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/opslify-com/opslifyd/internal/policy"
	"github.com/opslify-com/opslifyd/internal/trace"
)

// F9.3 — dynamic AWS credentials through the F5.1 container-credentials
// endpoint. Nothing is leased at session create: the sandbox's AWS SDK fetches
// from the endpoint, and the FIRST fetch leases an STS credential from Vault for
// this session. The served Expiration is the lease's, so the SDK refreshes
// before it lapses; a refresh leases anew and revokes the replaced lease.

const (
	// leaseFetchTimeout bounds one lease from Vault. The context is detached
	// from the sandbox's HTTP request: a client that hangs up mid-lease must not
	// abandon a credential Vault has already minted.
	leaseFetchTimeout = 30 * time.Second
	maxRefreshMargin  = 5 * time.Minute
)

// SetLeases wires the F9.3 lease manager. Without it a dynamic ref is never
// leased: a read of one is refused (and revoked) by the backend.
func (in *Injector) SetLeases(lm *LeaseManager) {
	if in != nil {
		in.leases = lm
	}
}

// injectDynamic handles a grant whose ref is dynamic. It returns handled=false
// for a static ref (the caller resolves it as before).
func (in *Injector) injectDynamic(ctx context.Context, rec *trace.Recorder, sessionID string, grants []policy.Cred, grant policy.Cred, token, endpointBase string, si *SessionInjection) (handled bool) {
	if in.leases == nil {
		return false
	}
	dyn, err := in.leases.IsDynamic(ctx, grant.Name)
	if err != nil {
		if strings.ContainsRune(grant.Name, ':') {
			// An external ref we cannot classify is not resolved at all: reading a
			// dynamic path as if it were static would mint an untracked lease.
			si.Warnings = append(si.Warnings, fmt.Sprintf("cred %q not injected: %v", grant.Name, err))
			return true
		}
		return false
	}
	if !dyn {
		return false
	}
	if grant.Provider != "aws" {
		// Not injected at session create, and never into every exec: a dynamic
		// non-AWS credential (database engine) is leased at exec time and injected
		// only into the commands the daemon policy's cred_env names (session pkg).
		return true
	}
	if endpointBase == "" || in.server == nil {
		si.Warnings = append(si.Warnings, fmt.Sprintf("cred %q not injected: dynamic aws credentials need the creds endpoint (no env fallback)", grant.Name))
		return true
	}
	p := &awsLeaseProvider{lm: in.leases, rec: rec, sessionID: sessionID, grants: grants, ref: grant.Name, now: in.now}
	in.server.RegisterProvider(sessionID, token, p.fetch)
	si.Env = append(si.Env,
		"AWS_CONTAINER_CREDENTIALS_FULL_URI="+strings.TrimRight(endpointBase, "/")+CredPath+sessionID,
		"AWS_CONTAINER_CREDENTIALS_TOKEN="+token,
	)
	return true
}

// awsLeaseProvider leases on first fetch and re-leases near expiry.
type awsLeaseProvider struct {
	lm        *LeaseManager
	rec       *trace.Recorder
	sessionID string
	grants    []policy.Cred
	ref       string
	now       func() time.Time

	mu    sync.Mutex
	body  []byte
	lease Lease
	have  bool
}

func (p *awsLeaseProvider) fresh(now time.Time) bool {
	if !p.have {
		return false
	}
	margin := min(p.lease.TTL()/3, maxRefreshMargin)
	return now.Before(p.lease.ExpiresAt.Add(-margin))
}

func (p *awsLeaseProvider) fetch(reqCtx context.Context) ([]byte, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fresh(p.now()) {
		return p.body, "application/json", nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), leaseFetchTimeout)
	defer cancel()
	value, l, err := p.lm.Acquire(ctx, p.rec, p.sessionID, p.grants, p.ref)
	if err != nil {
		return nil, "", err
	}
	body, err := awsDocFromLease(value, l.ExpiresAt)
	Zeroize(value)
	if err != nil {
		p.lm.Release(ctx, p.rec, l)
		return nil, "", err
	}
	old, hadOld := p.lease, p.have
	Zeroize(p.body)
	p.body, p.lease, p.have = body, l, true
	if hadOld {
		p.lm.Release(ctx, p.rec, old)
	}
	return body, "application/json", nil
}

// awsDocFromLease converts Vault aws-engine data into the container-credentials
// document the AWS SDK expects.
func awsDocFromLease(value []byte, exp time.Time) ([]byte, error) {
	var d struct {
		AccessKey     string `json:"access_key"`
		SecretKey     string `json:"secret_key"`
		SecurityToken string `json:"security_token"`
	}
	if err := json.Unmarshal(value, &d); err != nil || d.AccessKey == "" || d.SecretKey == "" {
		return nil, &ResolveError{Reason: ReasonFieldMissing, Err: fmt.Errorf("%w: the aws engine response has no access_key/secret_key", ErrInvalidInput)}
	}
	doc := map[string]string{
		"AccessKeyId":     d.AccessKey,
		"SecretAccessKey": d.SecretKey,
		"Expiration":      exp.UTC().Format(time.RFC3339),
	}
	if d.SecurityToken != "" {
		doc["Token"] = d.SecurityToken
	}
	return json.Marshal(doc)
}
