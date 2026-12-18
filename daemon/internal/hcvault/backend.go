package hcvault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
)

// ReadLocal reads a value from the LOCAL vault. It is how a backend obtains its
// own credential (AppRole secret-id, static token) without that credential ever
// being written into backends.yaml.
type ReadLocal func(ctx context.Context, ref string) ([]byte, error)

const (
	maxResponse   = 1 << 20  // bound every Vault response body
	maxTokenFile  = 64 << 10 // bound a JWT / service-account token file
	refreshMargin = 10 * time.Second
	maxBackoff    = time.Minute
)

// Backend is a read-only Vault / OpenBao SecretBackend.
//
// Concurrency: mu guards the token and serialises logins, so N concurrent
// resolves that all find the token missing produce ONE login, not N (no login
// storm against Vault). Reads themselves run outside the lock.
type Backend struct {
	cfg       Config
	base      string
	hc        *http.Client
	readLocal ReadLocal
	log       *slog.Logger
	now       func() time.Time

	mu       sync.Mutex
	tok      tokenState
	secretID []byte // unwrapped AppRole secret-id, held in memory for re-login
	mounts   mountCache
	authErr  error // last login failure, for health

	startOnce sync.Once
	stopOnce  sync.Once
	started   bool // set under startOnce; read by Close after stopOnce
	stop      chan struct{}
	done      chan struct{}
}

// tokenState is the daemon's Vault token. It lives in memory only: never on
// disk, never logged, never in an error string, never in a response.
type tokenState struct {
	value     string
	accessor  string    // F9.5: hashed into cred.resolve; never recorded raw
	expires   time.Time // zero = does not expire
	renewable bool
}

func (t tokenState) usable(now time.Time) bool {
	return t.value != "" && (t.expires.IsZero() || now.Before(t.expires.Add(-refreshMargin)))
}

// New validates cfg and builds a backend. It does not contact Vault; call
// Start to log in and keep the token renewed.
func New(cfg Config, readLocal ReadLocal, log *slog.Logger) (*Backend, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if readLocal == nil {
		return nil, fmt.Errorf("hcvault: backend %q needs a local vault reader", cfg.Name)
	}
	if log == nil {
		log = slog.Default()
	}
	timeout, _ := cfg.timeout()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.TLSServerName}
	if cfg.CACert != "" {
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("hcvault: backend %q: ca_cert: %w", cfg.Name, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("hcvault: backend %q: ca_cert %s holds no PEM certificate", cfg.Name, cfg.CACert)
		}
		tlsCfg.RootCAs = pool
	}
	hc := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			// The daemon's own network, never an environment proxy: HTTPS_PROXY
			// would route the daemon's token through a third party.
			Proxy:               nil,
			TLSClientConfig:     tlsCfg,
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
		},
		// Never follow a redirect. A standby node redirects to the active one,
		// and following it would re-send X-Vault-Token to wherever Location
		// points. A redirect is reported as "standby" instead.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Backend{
		cfg:       cfg,
		base:      strings.TrimRight(cfg.Address, "/"),
		hc:        hc,
		readLocal: readLocal,
		log:       log.With("backend", cfg.Name),
		now:       time.Now,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}, nil
}

// Start logs in and keeps the token renewed in the background until Close.
// A failed login does not stop the daemon: resolves fail closed with reason
// auth_failed and the loop retries with backoff.
func (b *Backend) Start() {
	b.startOnce.Do(func() {
		b.mu.Lock()
		b.started = true
		b.mu.Unlock()
		go b.renewLoop()
	})
}

// Close stops renewal and drops the token from memory.
func (b *Backend) Close() {
	b.stopOnce.Do(func() {
		// Prevent a later Start from launching a loop nobody will stop.
		b.startOnce.Do(func() {})
		close(b.stop)
		b.mu.Lock()
		started := b.started
		b.mu.Unlock()
		if started {
			<-b.done
		}
		b.mu.Lock()
		b.tok = tokenState{}
		broker.Zeroize(b.secretID)
		b.secretID = nil
		b.mu.Unlock()
	})
}

// Describe returns the credential-free description shown by `backend ls`.
func (b *Backend) Describe() broker.BackendDescription {
	return broker.BackendDescription{
		Address:     b.cfg.Address,
		Namespace:   b.cfg.Namespace,
		AuthMethod:  b.cfg.Auth.Method,
		StaticToken: b.cfg.Auth.Method == AuthToken,
	}
}

// --- SecretBackend ----------------------------------------------------------

// Get reads ref ("<path>[#field]") from Vault. DAEMON-INTERNAL like every Get.
// KV v2 responses ({data:{data:…, metadata:…}}) are unwrapped; KV v1 and other
// engines return their data map directly. Without #field the secret must have
// exactly one field.
func (b *Backend) Get(ctx context.Context, ref string) ([]byte, broker.SecretMeta, error) {
	path, field, _ := strings.Cut(ref, "#")
	resp, err := b.authed(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, broker.SecretMeta{}, err
	}
	if resp.LeaseID != "" {
		// A read that minted a lease went through the static path, so nothing
		// would ever revoke it. Revoke it now and refuse: dynamic refs are leased
		// per session (F9.3), never read as if they were stored values.
		_ = b.Revoke(ctx, resp.LeaseID)
		return nil, broker.SecretMeta{}, &broker.ResolveError{Reason: broker.ReasonUnsupported,
			Err: fmt.Errorf("%s is a dynamic secret (it minted lease %s, now revoked); it can only be leased per session", path, resp.LeaseID)}
	}
	value, err := extract(resp.Data, field)
	if err != nil {
		return nil, broker.SecretMeta{}, err
	}
	return value, b.correlation(ctx, broker.SecretMeta{Ref: ref}, path, resp), nil
}

// Put is refused: opslifyd reads from Vault; Vault's own tooling writes it.
func (b *Backend) Put(context.Context, string, []byte, broker.PutMeta, bool) error {
	return b.readOnly("write")
}

// Delete is refused, as Put.
func (b *Backend) Delete(context.Context, string) error { return b.readOnly("delete") }

// List never enumerates Vault. Referenced refs are listed by the consumer index.
func (b *Backend) List(context.Context) ([]broker.SecretMeta, error) { return nil, nil }

func (b *Backend) readOnly(op string) error {
	return &broker.ResolveError{Reason: broker.ReasonUnsupported,
		Err: fmt.Errorf("%w: backend %q is read-only; %s with `vault` tooling", broker.ErrUnsupported, b.cfg.Name, op)}
}

// extract selects the value from a read's data.
func extract(data map[string]any, field string) ([]byte, error) {
	inner := data
	if d, ok := data["data"]; ok {
		if _, isKV2 := data["metadata"]; isKV2 {
			m, _ := d.(map[string]any)
			inner = m // nil for a deleted/destroyed KV v2 version
		}
	}
	if len(inner) == 0 {
		return nil, &broker.ResolveError{Reason: broker.ReasonNotFound, Err: fmt.Errorf("%w: secret has no data (deleted or destroyed version?)", broker.ErrNotFound)}
	}
	keys := make([]string, 0, len(inner))
	for k := range inner {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if field == "" {
		if len(keys) != 1 {
			return nil, &broker.ResolveError{Reason: broker.ReasonFieldMissing,
				Err: fmt.Errorf("secret has %d fields (%s); select one with #<field>", len(keys), strings.Join(keys, ", "))}
		}
		field = keys[0]
	}
	v, ok := inner[field]
	if !ok || v == nil {
		return nil, &broker.ResolveError{Reason: broker.ReasonFieldMissing,
			Err: fmt.Errorf("secret has no field %q (fields: %s)", field, strings.Join(keys, ", "))}
	}
	if s, ok := v.(string); ok {
		return []byte(s), nil
	}
	return json.Marshal(v)
}

// --- health and test ----------------------------------------------------------

// Health reports reachability and cached token state. It does not log in.
func (b *Backend) Health(ctx context.Context) broker.BackendHealth {
	h := broker.BackendHealth{CheckedAt: b.now().UTC()}
	status, detail := b.sysHealth(ctx)
	h.Status, h.Detail = status, detail
	b.mu.Lock()
	tok, authErr := b.tok, b.authErr
	b.mu.Unlock()
	if status != broker.HealthOK {
		return h
	}
	switch {
	case tok.value == "" && authErr != nil:
		h.Status, h.Detail = broker.HealthAuthFailed, authErr.Error()
	case tok.value == "":
		h.Status, h.Detail = broker.HealthDegraded, "not logged in yet"
	case !tok.usable(b.now()):
		h.Status, h.Detail = broker.HealthDegraded, "token expired; re-login pending"
	default:
		h.TokenExpiresAt = tok.expires
	}
	return h
}

// Test runs reach → authenticate → token checks and reports each step. It
// performs a FRESH login, so it proves the configured credential works now.
func (b *Backend) Test(ctx context.Context) []broker.TestStep {
	var steps []broker.TestStep
	status, detail := b.sysHealth(ctx)
	reach := broker.TestStep{Name: "reach", OK: status == broker.HealthOK || status == broker.HealthStandby, Detail: status}
	if detail != "" {
		reach.Detail = status + ": " + detail
	}
	steps = append(steps, reach)
	if !reach.OK {
		return steps
	}
	b.mu.Lock()
	err := b.loginLocked(ctx)
	tok := b.tok
	b.mu.Unlock()
	if err != nil {
		return append(steps, broker.TestStep{Name: "authenticate", Detail: err.Error()})
	}
	steps = append(steps, broker.TestStep{Name: "authenticate", OK: true, Detail: b.cfg.Auth.Method})
	ttl := "does not expire"
	if !tok.expires.IsZero() {
		ttl = "expires in " + tok.expires.Sub(b.now()).Round(time.Second).String()
		if tok.renewable {
			ttl += ", renewable"
		}
	}
	return append(steps, broker.TestStep{Name: "token", OK: true, Detail: "not root; " + ttl})
}

func (b *Backend) sysHealth(ctx context.Context) (string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.base+"/v1/sys/health", nil)
	if err != nil {
		return broker.HealthUnreachable, err.Error()
	}
	b.headers(req, "")
	resp, err := b.hc.Do(req)
	if err != nil {
		return broker.HealthUnreachable, transportDetail(err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	resp.Body.Close()
	switch resp.StatusCode {
	case 200:
		return broker.HealthOK, ""
	case 429, 472, 473:
		return broker.HealthStandby, "reached a standby node; point address at the active node or a load balancer"
	case 501:
		return broker.HealthUninitialized, "vault is not initialized"
	case 503:
		return broker.HealthSealed, "vault is sealed"
	default:
		return broker.HealthUnreachable, fmt.Sprintf("sys/health returned HTTP %d", resp.StatusCode)
	}
}

// --- token lifecycle ----------------------------------------------------------

// token returns a usable token, logging in (single-flight) if needed.
func (b *Backend) token(ctx context.Context) (string, error) {
	st, err := b.tokenState(ctx)
	return st.value, err
}

// tokenState returns the usable token with its accessor, logging in if needed.
func (b *Backend) tokenState(ctx context.Context) (tokenState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tok.usable(b.now()) {
		return b.tok, nil
	}
	if err := b.loginLocked(ctx); err != nil {
		return tokenState{}, err
	}
	return b.tok, nil
}

// authed performs a token-authenticated request. On permission_denied it checks
// whether the TOKEN is the problem (revoked out of band, expired early): only
// then does it re-login and retry once. A genuinely forbidden path does not
// trigger a login, so a bad grant cannot turn into a login storm.
func (b *Backend) authed(ctx context.Context, method, path string, body any) (*vaultResponse, error) {
	st, err := b.tokenState(ctx)
	if err != nil {
		return nil, err
	}
	tok := st.value
	resp, err := b.request(ctx, method, path, tok, body)
	if err == nil {
		resp.accessor = st.accessor
	}
	if broker.ReasonOf(err) != broker.ReasonPermissionDenied {
		return resp, err
	}
	if _, lerr := b.request(ctx, http.MethodGet, "auth/token/lookup-self", tok, nil); lerr == nil {
		return nil, err // the token is fine; the path is not allowed
	}
	b.mu.Lock()
	if b.tok.value == tok {
		b.tok = tokenState{}
	}
	b.mu.Unlock()
	st, lerr := b.tokenState(ctx)
	if lerr != nil {
		return nil, lerr
	}
	resp, err = b.request(ctx, method, path, st.value, body)
	if err == nil {
		resp.accessor = st.accessor
	}
	return resp, err
}

// loginLocked authenticates with the configured machine identity, then looks
// the token up to learn its TTL and to REFUSE a root token. b.mu must be held.
func (b *Backend) loginLocked(ctx context.Context) (err error) {
	// A login serves every session, so it is labelled with none (F9.5).
	ctx = broker.WithSessionID(ctx, "")
	defer func() {
		b.authErr = err
		if err != nil {
			b.tok = tokenState{}
			if broker.ReasonOf(err) == "" {
				err = &broker.ResolveError{Reason: broker.ReasonAuthFailed, Err: err}
			}
		}
	}()
	var tok string
	switch b.cfg.Auth.Method {
	case AuthToken:
		v, err := b.readLocal(ctx, b.cfg.Auth.TokenRef)
		if err != nil {
			return fmt.Errorf("read token_ref %q: %w", b.cfg.Auth.TokenRef, err)
		}
		tok = strings.TrimSpace(string(v))
		broker.Zeroize(v)
	case AuthAppRole:
		sid, err := b.secretIDLocked(ctx)
		if err != nil {
			return err
		}
		resp, err := b.request(ctx, http.MethodPost, "auth/"+b.cfg.Auth.Mount+"/login", "",
			map[string]string{"role_id": b.cfg.Auth.RoleID, "secret_id": string(sid)})
		broker.Zeroize(sid)
		if err != nil {
			return loginErr(err)
		}
		if tok, err = resp.clientToken(); err != nil {
			return err
		}
	case AuthJWT, AuthKubernetes:
		jwt, err := readTokenFile(b.cfg.Auth.TokenPath)
		if err != nil {
			return err
		}
		resp, err := b.request(ctx, http.MethodPost, "auth/"+b.cfg.Auth.Mount+"/login", "",
			map[string]string{"role": b.cfg.Auth.Role, "jwt": jwt})
		if err != nil {
			return loginErr(err)
		}
		if tok, err = resp.clientToken(); err != nil {
			return err
		}
	}
	if tok == "" {
		return errors.New("login returned no token")
	}
	look, err := b.request(ctx, http.MethodGet, "auth/token/lookup-self", tok, nil)
	if err != nil {
		return fmt.Errorf("token lookup failed: %w", err)
	}
	if policies := stringList(look.Data["policies"]); slices.Contains(policies, "root") {
		return errors.New("refusing a root token: give opslifyd a role with read access to specific paths only")
	}
	accessor, _ := look.Data["accessor"].(string)
	st := tokenState{value: tok, accessor: accessor, renewable: boolOf(look.Data["renewable"])}
	if ttl := intOf(look.Data["ttl"]); ttl > 0 {
		st.expires = b.now().Add(time.Duration(ttl) * time.Second)
	}
	b.tok = st
	b.log.Info("hcvault: logged in", "method", b.cfg.Auth.Method, "expires", st.expires, "renewable", st.renewable)
	return nil
}

// loginErr keeps a transport-level reason (sealed, unreachable, standby) and
// reports anything else as an authentication failure.
func loginErr(err error) error {
	switch broker.ReasonOf(err) {
	case broker.ReasonSealed, broker.ReasonUnreachable, broker.ReasonStandby:
		return err
	}
	return &broker.ResolveError{Reason: broker.ReasonAuthFailed, Err: fmt.Errorf("login: %w", err)}
}

// secretIDLocked returns the AppRole secret-id. A response-wrapped secret-id is
// unwrapped once and held in memory: the wrapping token is single-use, so a
// daemon restart needs a fresh one (by design — that is what wrapping buys).
func (b *Backend) secretIDLocked(ctx context.Context) ([]byte, error) {
	if b.secretID != nil {
		return slices.Clone(b.secretID), nil
	}
	v, err := b.readLocal(ctx, b.cfg.Auth.SecretIDRef)
	if err != nil {
		return nil, fmt.Errorf("read secret_id_ref %q: %w", b.cfg.Auth.SecretIDRef, err)
	}
	if !b.cfg.Auth.SecretIDWrapped {
		return v, nil
	}
	wrapping := strings.TrimSpace(string(v))
	broker.Zeroize(v)
	resp, err := b.request(ctx, http.MethodPost, "sys/wrapping/unwrap", wrapping, nil)
	if err != nil {
		return nil, fmt.Errorf("unwrap secret-id (wrapping tokens are single-use; store a fresh one after a restart): %w", err)
	}
	sid, _ := resp.Data["secret_id"].(string)
	if sid == "" {
		return nil, errors.New("unwrapped response carries no secret_id")
	}
	b.secretID = []byte(sid)
	return slices.Clone(b.secretID), nil
}

func readTokenFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("read token_path: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil {
		return "", fmt.Errorf("read token_path: %w", err)
	}
	if len(b) > maxTokenFile {
		return "", fmt.Errorf("token_path %s is larger than %d bytes", path, maxTokenFile)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("token_path %s is empty", path)
	}
	return t, nil
}

// renewLoop keeps the token alive: renew at ~2/3 of the remaining TTL, re-login
// when renewal fails, the token is not renewable, or max_ttl is near.
func (b *Backend) renewLoop() {
	defer close(b.done)
	backoff := time.Second
	wait := time.Duration(0)
	for {
		t := time.NewTimer(wait)
		select {
		case <-b.stop:
			t.Stop()
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*b.hc.Timeout)
		err := b.refresh(ctx)
		cancel()
		if err != nil {
			b.log.Warn("hcvault: token refresh failed; resolves fail closed until it succeeds", "err", err, "retry_in", backoff)
			wait, backoff = backoff, min(backoff*2, maxBackoff)
			continue
		}
		backoff = time.Second
		wait = b.nextWake()
	}
}

func (b *Backend) refresh(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tok := b.tok
	if tok.value == "" || !tok.renewable || tok.expires.IsZero() || !tok.usable(b.now()) {
		if tok.value != "" && tok.expires.IsZero() {
			return nil // a non-expiring token: nothing to renew
		}
		return b.loginLocked(ctx)
	}
	resp, err := b.request(ctx, http.MethodPost, "auth/token/renew-self", tok.value, map[string]any{})
	if err != nil || resp.Auth == nil || resp.Auth.LeaseDuration <= 0 {
		return b.loginLocked(ctx)
	}
	b.tok.expires = b.now().Add(time.Duration(resp.Auth.LeaseDuration) * time.Second)
	if time.Duration(resp.Auth.LeaseDuration)*time.Second < 3*refreshMargin {
		// max_ttl is capping renewals: start a fresh token instead.
		return b.loginLocked(ctx)
	}
	return nil
}

func (b *Backend) nextWake() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tok.expires.IsZero() {
		return time.Hour
	}
	return max(b.tok.expires.Sub(b.now())*2/3, time.Second)
}

// --- HTTP -------------------------------------------------------------------

type vaultResponse struct {
	RequestID     string         `json:"request_id"`
	LeaseID       string         `json:"lease_id"`
	LeaseDuration int            `json:"lease_duration"`
	Renewable     bool           `json:"renewable"`
	Data          map[string]any `json:"data"`
	Auth          *struct {
		ClientToken   string `json:"client_token"`
		LeaseDuration int    `json:"lease_duration"`
		Renewable     bool   `json:"renewable"`
	} `json:"auth"`
	Errors []string `json:"errors"`

	accessor string // accessor of the token that made the request (F9.5)
}

func (r *vaultResponse) clientToken() (string, error) {
	if r.Auth == nil || r.Auth.ClientToken == "" {
		return "", errors.New("login response carries no client token")
	}
	return r.Auth.ClientToken, nil
}

func (b *Backend) headers(req *http.Request, token string) {
	req.Header.Set("X-Vault-Request", "true")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if b.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", b.cfg.Namespace)
	}
	// F9.5: label the request with its opslify session, per request, so Vault's
	// audit device can be filtered by session (once the header is configured
	// for auditing; see docs/guides/verify-audit.md).
	if sid := broker.SessionIDFrom(req.Context()); sid != "" {
		req.Header.Set(SessionHeader, sid)
	}
}

// SessionHeader carries the opslify session id on every Vault request made for
// a session.
const SessionHeader = "X-Opslify-Session"

// correlation fills the F9.5 fields of a read's metadata: the backend-side
// path, its engine mount (best effort, from the cached mount lookup) and the
// request id and token accessor Vault's audit device records for the read.
func (b *Backend) correlation(ctx context.Context, meta broker.SecretMeta, path string, resp *vaultResponse) broker.SecretMeta {
	meta.Path = path
	meta.BackendRequestID = resp.RequestID
	meta.TokenAccessor = resp.accessor
	if mp, _, err := b.mountOf(ctx, path); err == nil {
		meta.Mount = mp
	}
	return meta
}

// request performs one Vault API call and maps failures to typed reasons. Error
// strings carry the method, path, status and Vault's own error text — never a
// token or a request body.
func (b *Backend) request(ctx context.Context, method, path, token string, body any) (*vaultResponse, error) {
	var rd io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, b.base+"/v1/"+path, rd)
	if err != nil {
		return nil, err
	}
	b.headers(req, token)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, &broker.ResolveError{Reason: broker.ReasonUnreachable, Err: fmt.Errorf("%s %s: %s", method, path, transportDetail(err))}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, &broker.ResolveError{Reason: broker.ReasonUnreachable, Err: fmt.Errorf("%s %s: read response: %v", method, path, err)}
	}
	if len(raw) > maxResponse {
		return nil, &broker.ResolveError{Reason: broker.ReasonBackendError, Err: fmt.Errorf("%s %s: response larger than %d bytes", method, path, maxResponse)}
	}
	var out vaultResponse
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out) // an error page is still classified by status
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return &out, nil
	}
	msg := fmt.Sprintf("%s %s: HTTP %d", method, path, resp.StatusCode)
	if len(out.Errors) > 0 {
		e := strings.Join(out.Errors, "; ")
		if len(e) > 300 {
			e = e[:300] + "…"
		}
		msg += ": " + e
	}
	reason := broker.ReasonBackendError
	var base error = errors.New(msg)
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		reason = broker.ReasonStandby
		base = fmt.Errorf("%s (redirect not followed: point address at the active node or a load balancer)", msg)
	case resp.StatusCode == http.StatusForbidden:
		reason = broker.ReasonPermissionDenied
	case resp.StatusCode == http.StatusNotFound:
		reason = broker.ReasonNotFound
		base = fmt.Errorf("%w: %s", broker.ErrNotFound, msg)
	case resp.StatusCode == http.StatusServiceUnavailable:
		reason = broker.ReasonSealed
	case resp.StatusCode == http.StatusTooManyRequests:
		reason = broker.ReasonUnreachable
	}
	return nil, &broker.ResolveError{Reason: reason, Err: base}
}

// transportDetail strips the URL from a transport error, keeping the cause.
func transportDetail(err error) string {
	var ue interface{ Unwrap() error }
	if errors.As(err, &ue) && ue.Unwrap() != nil {
		return ue.Unwrap().Error()
	}
	return err.Error()
}

func stringList(v any) []string {
	in, _ := v.([]any)
	out := make([]string, 0, len(in))
	for _, x := range in {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func boolOf(v any) bool { b, _ := v.(bool); return b }

func intOf(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

var _ broker.ExternalBackend = (*Backend)(nil)
