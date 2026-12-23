package hcvault

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/opslify-com/opslifyd/internal/broker"
)

func TestSignSSHKeyRequestsAUserCertForThePrincipals(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := broker.WithSessionID(context.Background(), "s-ssh")
	cert, meta, err := b.SignSSHKey(ctx, "ssh/sign/deploy", "ssh-ed25519 AAAAPUB c", []string{"deploy", "ops"}, 20*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cert, "ssh-ed25519-cert-v01@openssh.com ") {
		t.Fatalf("cert = %q", cert)
	}
	fv.mu.Lock()
	body := fv.lastBody
	fv.mu.Unlock()
	if body["cert_type"] != "user" || body["valid_principals"] != "deploy,ops" || body["ttl"] != "1200s" || body["public_key"] != "ssh-ed25519 AAAAPUB c" {
		t.Fatalf("sign body = %v", body)
	}
	if meta.Mount != "ssh/" || meta.Path != "ssh/sign/deploy" || meta.Scope != "serial:1a-2b" || meta.BackendRequestID == "" {
		t.Fatalf("meta = %+v", meta)
	}
}

func TestSignSSHKeyRefusesOTPAndOtherPaths(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	ctx := context.Background()
	for _, ref := range []string{"ssh/creds/otp-role", "ssh/sign/", "ssh/sign/a/b", "kv/data/x", "ssh/sign/deploy#field"} {
		if _, _, err := b.SignSSHKey(ctx, ref, "ssh-ed25519 AAAA c", []string{"u"}, time.Minute); err == nil {
			t.Errorf("%s: signed", ref)
		}
	}
	if _, _, err := b.SignSSHKey(ctx, "ssh/sign/deploy", "ssh-ed25519 AAAA c", nil, time.Minute); err == nil {
		t.Error("signed with no principals")
	}
}

func TestKubernetesLeaseNeedsTheNamespace(t *testing.T) {
	b, fv, _ := appRoleBackend(t)
	ctx := context.Background()
	if _, _, _, err := b.Lease(ctx, "kubernetes/creds/deployer#service_account_token", time.Minute); err == nil {
		t.Fatal("leased a kubernetes token without a namespace")
	}
	ctx = broker.WithLeaseParams(ctx, map[string]string{"kubernetes_namespace": "apps"})
	v, l, meta, err := b.Lease(ctx, "kubernetes/creds/deployer#service_account_token", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(v), "SEEDED-SA-TOKEN-") || l.ID == "" || meta.Provider != "kubernetes" {
		t.Fatalf("value=%q lease=%+v meta=%+v", v, l, meta)
	}
	fv.mu.Lock()
	body := fv.lastBody
	fv.mu.Unlock()
	if body["kubernetes_namespace"] != "apps" || body["ttl"] != "900s" {
		t.Fatalf("lease body = %v", body)
	}
	if err := b.Revoke(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
}

func TestSSHMountIsNeverLeased(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	if _, _, _, err := b.Lease(context.Background(), "ssh/creds/otp-role", time.Minute); err == nil {
		t.Fatal("leased from an ssh mount")
	}
}

func TestMountOfReportsMountAndType(t *testing.T) {
	b, _, _ := appRoleBackend(t)
	for ref, want := range map[string][2]string{
		"kubernetes/creds/r#service_account_token": {"kubernetes/", "kubernetes"},
		"ssh/sign/r":        {"ssh/", "ssh"},
		"kv/data/ci/gitlab": {"kv/", "kv"},
	} {
		m, typ, err := b.MountOf(context.Background(), ref)
		if err != nil || m != want[0] || typ != want[1] {
			t.Errorf("%s: %q %q %v", ref, m, typ, err)
		}
	}
}
