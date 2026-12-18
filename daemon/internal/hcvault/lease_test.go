package hcvault

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
)

func TestDynamicDetectionAsksVaultForTheMountType(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	ctx := context.Background()
	for ref, want := range map[string]bool{
		"aws/creds/deploy":        true,
		"database/creds/readonly": true,
		"kv/data/ci/gitlab#token": false,
	} {
		got, err := b.IsDynamic(ctx, ref)
		if err != nil || got != want {
			t.Errorf("%s: dynamic=%v err=%v, want %v", ref, got, err, want)
		}
	}
}

func TestAWSLeaseRequestsTheSessionTTL(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	v, l, meta, err := b.Lease(context.Background(), "aws/creds/deploy", 20*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]string
	if json.Unmarshal(v, &d) != nil || d["access_key"] != "AKIA-SEEDED-1" {
		t.Fatalf("value = %s", v)
	}
	if l.ID != "aws/creds/deploy/lease-1" || l.TTL() != 900*time.Second || !l.Renewable {
		t.Fatalf("lease = %+v", l)
	}
	if meta.Provider != "aws" || !strings.HasPrefix(meta.BackendRequestID, "req-") {
		t.Fatalf("meta = %+v", meta)
	}
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if len(fv.awsTTLs) != 1 || fv.awsTTLs[0] != "1200s" {
		t.Fatalf("requested ttl %v, want [1200s]", fv.awsTTLs)
	}
}

func TestDatabaseLeaseFieldSelection(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	v, l, _, err := b.Lease(context.Background(), "database/creds/readonly#username", 0)
	if err != nil || string(v) != "v-opslify-1" || l.ID == "" {
		t.Fatalf("%q %+v %v", v, l, err)
	}
}

func TestRevokeIsIdempotent(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := context.Background()
	_, l, _, err := b.Lease(ctx, "aws/creds/deploy", 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Revoke(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
	if err := b.Revoke(ctx, l.ID); err != nil {
		t.Fatalf("revoking an already-revoked lease must succeed (it is gone): %v", err)
	}
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if len(fv.leases) != 0 {
		t.Fatalf("lease still live: %v", fv.leases)
	}
}

// A dynamic path read through the static Get must not leave a lease behind.
func TestStaticReadOfADynamicPathRevokesAndRefuses(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	_, _, err := b.Get(context.Background(), "aws/creds/deploy")
	if broker.ReasonOf(err) != broker.ReasonUnsupported {
		t.Fatalf("err = %v", err)
	}
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if len(fv.leases) != 0 {
		t.Fatalf("a static read left lease(s) live: %v", fv.leases)
	}
}

func TestLeasingAStaticPathIsRefused(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	if _, _, _, err := b.Lease(context.Background(), "kv/data/ci/gitlab#token", 0); broker.ReasonOf(err) != broker.ReasonUnsupported {
		t.Fatalf("err = %v", err)
	}
}
