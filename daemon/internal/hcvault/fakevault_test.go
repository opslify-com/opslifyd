package hcvault

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeVault implements just enough of the Vault HTTP API for the backend: the
// three logins, unwrap, lookup-self, renew-self, KV v1/v2 reads and sys/health.
type fakeVault struct {
	t *testing.T

	mu         sync.Mutex
	sealed     bool
	redirect   bool
	tokens     map[string]fakeToken
	next       int
	logins     int
	renewals   int
	unwraps    int
	roleID     string
	secretID   string
	wrapped    map[string]string // wrapping token -> secret-id
	jwtRole    string
	jwt        string
	rootLogin  bool // logins mint a root-policy token
	loginTTL   int
	renewable  bool
	kv2        map[string]map[string]any // path under kv/data/
	kv1        map[string]map[string]any // full path
	forbidden  map[string]bool
	namespaces []string
	leases     map[string]bool // live lease ids
	leaseN     int
	awsTTLs    []string
	revokes    int
	reqN       int
	auditLog   []map[string]any // file-audit-device style response records
	seen       []seenRequest    // every request, with its session header
	lastBody   map[string]any   // body of the last engine write (ssh sign, k8s creds)
}

type seenRequest struct {
	path, session string
}

// audit appends a Vault file-audit "response" record for a served read.
func (fv *fakeVault) audit(r *http.Request, path, rid string) {
	headers := map[string]any{}
	if sid := r.Header.Get("X-Opslify-Session"); sid != "" {
		headers["x-opslify-session"] = []string{sid}
	}
	fv.auditLog = append(fv.auditLog, map[string]any{
		"type": "response", "time": "2026-12-18T10:00:00Z", "error": "",
		"auth":     map[string]any{"accessor": "hmac-sha256:vault-side", "client_token": "hmac-sha256:vault-side"},
		"request":  map[string]any{"id": rid, "operation": "read", "path": path, "headers": headers, "namespace": map[string]any{"id": "root"}},
		"response": map[string]any{"data": map[string]any{"value": "hmac-sha256:vault-side"}},
	})
}

func (fv *fakeVault) rid() string {
	fv.reqN++
	return fmt.Sprintf("req-%d", fv.reqN)
}

type fakeToken struct {
	policies  []string
	ttl       int
	renewable bool
}

func newFakeVault(t *testing.T) (*fakeVault, *httptest.Server) {
	fv := &fakeVault{
		t:         t,
		tokens:    map[string]fakeToken{},
		roleID:    "role-1",
		secretID:  "SEEDED-SECRET-ID-7f3a",
		wrapped:   map[string]string{},
		jwtRole:   "opslify",
		jwt:       "SEEDED-JWT-91bc",
		loginTTL:  3600,
		renewable: true,
		kv2:       map[string]map[string]any{},
		kv1:       map[string]map[string]any{},
		forbidden: map[string]bool{},
		leases:    map[string]bool{},
	}
	srv := httptest.NewServer(http.HandlerFunc(fv.serve))
	t.Cleanup(srv.Close)
	return fv, srv
}

func (fv *fakeVault) mint() string {
	fv.next++
	tok := fmt.Sprintf("hvs.SEEDED-TOKEN-%d", fv.next)
	pol := []string{"default", "opslify-read"}
	if fv.rootLogin {
		pol = []string{"root"}
	}
	fv.tokens[tok] = fakeToken{policies: pol, ttl: fv.loginTTL, renewable: fv.renewable}
	return tok
}

func (fv *fakeVault) revokeAll() {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	fv.tokens = map[string]fakeToken{}
}

func (fv *fakeVault) count() (logins, renewals int) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	return fv.logins, fv.renewals
}

func reply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]any{"errors": []string{msg}})
}

func (fv *fakeVault) serve(w http.ResponseWriter, r *http.Request) {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if ns := r.Header.Get("X-Vault-Namespace"); ns != "" {
		fv.namespaces = append(fv.namespaces, ns)
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	fv.seen = append(fv.seen, seenRequest{path: path, session: r.Header.Get("X-Opslify-Session")})
	if path == "sys/health" {
		if fv.sealed {
			w.WriteHeader(503)
			return
		}
		reply(w, 200, map[string]any{"initialized": true, "sealed": false})
		return
	}
	if fv.redirect {
		w.Header().Set("Location", "https://elsewhere.invalid/v1/"+path)
		w.WriteHeader(307)
		return
	}
	if fv.sealed {
		fail(w, 503, "Vault is sealed")
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch path {
	case "auth/approle/login":
		if body["role_id"] != fv.roleID || body["secret_id"] != fv.secretID {
			fail(w, 400, "invalid role or secret ID")
			return
		}
		fv.logins++
		reply(w, 200, map[string]any{"auth": map[string]any{"client_token": fv.mint(), "lease_duration": fv.loginTTL, "renewable": fv.renewable}})
		return
	case "auth/jwt/login", "auth/kubernetes/login":
		if body["role"] != fv.jwtRole || body["jwt"] != fv.jwt {
			fail(w, 400, "invalid jwt")
			return
		}
		fv.logins++
		reply(w, 200, map[string]any{"auth": map[string]any{"client_token": fv.mint(), "lease_duration": fv.loginTTL, "renewable": fv.renewable}})
		return
	case "sys/wrapping/unwrap":
		sid, ok := fv.wrapped[r.Header.Get("X-Vault-Token")]
		if !ok {
			fail(w, 400, "wrapping token is not valid or does not exist")
			return
		}
		delete(fv.wrapped, r.Header.Get("X-Vault-Token")) // single use
		fv.unwraps++
		reply(w, 200, map[string]any{"data": map[string]any{"secret_id": sid}})
		return
	}
	tok, ok := fv.tokens[r.Header.Get("X-Vault-Token")]
	if !ok {
		fail(w, 403, "permission denied")
		return
	}
	switch {
	case path == "auth/token/lookup-self":
		reply(w, 200, map[string]any{"data": map[string]any{"policies": tok.policies, "ttl": tok.ttl, "renewable": tok.renewable,
			"accessor": "SEEDED-ACCESSOR-" + strings.TrimPrefix(r.Header.Get("X-Vault-Token"), "hvs.")}})
	case path == "auth/token/renew-self":
		fv.renewals++
		reply(w, 200, map[string]any{"auth": map[string]any{"client_token": r.Header.Get("X-Vault-Token"), "lease_duration": tok.ttl, "renewable": true}})
	case strings.HasPrefix(path, "sys/internal/ui/mounts/"):
		p := strings.TrimPrefix(path, "sys/internal/ui/mounts/")
		mount, typ := "secret/", "kv"
		for _, m := range []string{"kv/", "aws/", "database/", "kubernetes/", "ssh/"} {
			if strings.HasPrefix(p, m) {
				mount, typ = m, strings.TrimSuffix(m, "/")
			}
		}
		reply(w, 200, map[string]any{"data": map[string]any{"path": mount, "type": typ}})
	case path == "sys/leases/revoke":
		id, _ := body["lease_id"].(string)
		fv.revokes++
		if !fv.leases[id] {
			fail(w, 400, "invalid lease")
			return
		}
		delete(fv.leases, id)
		w.WriteHeader(204)
	case strings.HasPrefix(path, "ssh/sign/"):
		fv.lastBody = body
		rid := fv.rid()
		fv.audit(r, path, rid)
		reply(w, 200, map[string]any{"request_id": rid, "data": map[string]any{
			"serial_number": "1a-2b", "signed_key": "ssh-ed25519-cert-v01@openssh.com AAAASEEDEDCERT"}})
	case strings.HasPrefix(path, "kubernetes/creds/"):
		fv.lastBody = body
		fv.leaseN++
		id := fmt.Sprintf("%s/lease-%d", path, fv.leaseN)
		fv.leases[id] = true
		rid := fv.rid()
		fv.audit(r, path, rid)
		reply(w, 200, map[string]any{"request_id": rid, "lease_id": id, "lease_duration": 600, "renewable": false, "data": map[string]any{
			"service_account_token": fmt.Sprintf("SEEDED-SA-TOKEN-%d", fv.leaseN), "service_account_name": "sa", "service_account_namespace": body["kubernetes_namespace"]}})
	case strings.HasPrefix(path, "aws/creds/"), strings.HasPrefix(path, "database/creds/"):
		if ttl, ok := body["ttl"].(string); ok {
			fv.awsTTLs = append(fv.awsTTLs, ttl)
		}
		fv.leaseN++
		id := fmt.Sprintf("%s/lease-%d", path, fv.leaseN)
		fv.leases[id] = true
		data := map[string]any{"access_key": fmt.Sprintf("AKIA-SEEDED-%d", fv.leaseN), "secret_key": "SEEDED-SECRET", "security_token": "SEEDED-TOK"}
		if strings.HasPrefix(path, "database/") {
			data = map[string]any{"username": fmt.Sprintf("v-opslify-%d", fv.leaseN), "password": "SEEDED-DBPW"}
		}
		rid := fv.rid()
		fv.audit(r, path, rid)
		reply(w, 200, map[string]any{"request_id": rid, "lease_id": id, "lease_duration": 900, "renewable": true, "data": data})
	case fv.forbidden[path]:
		fail(w, 403, "permission denied")
	case strings.HasPrefix(path, "kv/data/"):
		d, ok := fv.kv2[strings.TrimPrefix(path, "kv/data/")]
		if !ok {
			reply(w, 404, map[string]any{"errors": []string{}})
			return
		}
		rid := fv.rid()
		fv.audit(r, path, rid)
		reply(w, 200, map[string]any{"request_id": rid, "data": map[string]any{"data": d, "metadata": map[string]any{"version": 1}}})
	default:
		d, ok := fv.kv1[path]
		if !ok {
			reply(w, 404, map[string]any{"errors": []string{}})
			return
		}
		rid := fv.rid()
		fv.audit(r, path, rid)
		reply(w, 200, map[string]any{"request_id": rid, "data": d})
	}
}
