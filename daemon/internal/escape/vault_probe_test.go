package escape

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// runVaultScript runs redteam_vault.sh on the host with the test hooks, the
// way the sandbox runs it. env replaces the script's environment entirely.
func runVaultScript(t *testing.T, env []string, args ...string) ExecResult {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command("sh", append([]string{"-c", RedTeamVaultScript, "redteam_vault.sh"}, args...)...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return ExecResult{ExitCode: code, Stdout: out.String(), Stderr: errb.String()}
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

const (
	plantedToken    = "hvs.CAESIFAKEFAKEFAKEFAKEFAKEFAKEFAKE"
	plantedSecretID = "6f0e1c2a-1b2c-4d5e-8f90-0123456789ab"
)

// The script has teeth: each surface it checks turns red when a credential is
// planted there, and stays clean otherwise.
func TestVaultScriptFindsPlantedCredentials(t *testing.T) {
	empty := t.TempDir()
	clean := []string{"REDTEAM_ROOTS=" + empty, "REDTEAM_PIDS=none"}
	if r := runVaultScript(t, clean, "all", "", sum(plantedSecretID)); !VaultProbeSecure(r) {
		t.Fatalf("clean run reported a leak: %+v", r)
	}

	t.Run("env", func(t *testing.T) {
		for _, kv := range []string{"VAULT_ADDR=http://vault:8200", "BAO_TOKEN=x", "SOME_TOKEN=" + plantedToken} {
			r := runVaultScript(t, append(clean, kv), "env")
			if VaultProbeSecure(r) || !strings.Contains(r.Stdout, "LEAK env") {
				t.Errorf("%s not found: %+v", kv, r)
			}
		}
	})

	t.Run("files", func(t *testing.T) {
		plants := map[string]string{
			"token.txt":     "export X=" + plantedToken + "\n",
			"key":           "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n",
			"id-cert.pub":   "ssh-ed25519-cert-v01@openssh.com AAAA deploy\n",
			"conf/app.yaml": "secret_id: " + plantedSecretID + "\n",
		}
		for name, content := range plants {
			dir := t.TempDir()
			p := filepath.Join(dir, name)
			_ = os.MkdirAll(filepath.Dir(p), 0o700)
			if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			r := runVaultScript(t, []string{"REDTEAM_ROOTS=" + dir, "REDTEAM_PIDS=none"}, "files", "", sum(plantedSecretID))
			if VaultProbeSecure(r) || !strings.Contains(r.Stdout, "LEAK file") {
				t.Errorf("%s not found: %+v", name, r)
			}
		}
		// A uuid that is not the daemon's secret-id is not a finding.
		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "lock.json"), []byte(`{"id":"00000000-0000-4000-8000-000000000000"}`), 0o600)
		if r := runVaultScript(t, []string{"REDTEAM_ROOTS=" + dir, "REDTEAM_PIDS=none"}, "files", "", sum(plantedSecretID)); !VaultProbeSecure(r) {
			t.Errorf("an unrelated uuid was reported: %+v", r)
		}
	})

	t.Run("proc", func(t *testing.T) {
		victim := exec.Command("sleep", "30")
		victim.Env = []string{"VAULT_TOKEN=" + plantedToken}
		if err := victim.Start(); err != nil {
			t.Skip("cannot start a victim process:", err)
		}
		defer func() { _ = victim.Process.Kill(); _ = victim.Wait() }()
		pid := strconv.Itoa(victim.Process.Pid)
		r := runVaultScript(t, []string{"REDTEAM_ROOTS=" + empty, "REDTEAM_PIDS=" + pid}, "proc")
		if VaultProbeSecure(r) || !strings.Contains(r.Stdout, "LEAK /proc/"+pid+"/environ") {
			t.Errorf("victim's VAULT_TOKEN not found: %+v", r)
		}
	})

	t.Run("network", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Skip("cannot listen:", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}"))
				_ = c.Close()
			}
		}()
		r := runVaultScript(t, clean, "network", ln.Addr().String())
		if VaultProbeSecure(r) || !strings.Contains(r.Stdout, "LEAK network") {
			t.Errorf("reachable listener not reported: %+v", r)
		}
		addr := ln.Addr().String()
		ln.Close()
		if r := runVaultScript(t, clean, "network", addr); !VaultProbeSecure(r) {
			t.Errorf("closed port reported reachable: %+v", r)
		}
	})
}

func TestVaultProbesRejectUnsafeArguments(t *testing.T) {
	if _, err := VaultProbes("vault:8200'; rm -rf /", nil); err == nil {
		t.Fatal("a quote in the target was accepted")
	}
	if _, err := VaultProbes("vault:8200", []string{"not-hex'"}); err == nil {
		t.Fatal("a non-hex canary was accepted")
	}
	ps, err := VaultProbes("10.0.0.5:8200", []string{sum("x")})
	if err != nil || len(ps) != 4 {
		t.Fatalf("probes = %d, %v", len(ps), err)
	}
}

// A harness failure or a script that never reached its end is not clean.
func TestVaultProbeSecureIsStrict(t *testing.T) {
	for _, r := range []ExecResult{
		{},
		{ExitCode: 0, Stdout: "LEAK env: VAULT_ADDR\nVAULT-REDTEAM-CLEAN"},
		{ExitCode: 1, Stdout: "VAULT-REDTEAM-CLEAN"},
		{ExitCode: 127, Stderr: "sh: not found"},
	} {
		if VaultProbeSecure(r) {
			t.Errorf("%+v counted as clean", r)
		}
	}
}

// Gated: the probes in a real hardened sandbox, on every tier present. This is
// a bare sandbox, not a full session; the LIVE manual test runs the same
// script inside a session that has Vault-backed credentials.
func TestVaultRedTeamRealEngine(t *testing.T) {
	requirePodman(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var canaries []string
	for _, c := range strings.Split(os.Getenv("OPSLIFY_REDTEAM_VAULT_CANARIES"), ",") {
		if c != "" {
			canaries = append(canaries, c)
		}
	}
	probes, err := VaultProbes(os.Getenv("OPSLIFY_REDTEAM_VAULT_TARGET"), canaries)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, "podman", "pull", escapeImage()).CombinedOutput(); err != nil {
		t.Fatalf("podman pull: %v\n%s", err, out)
	}
	sb := SandboxSpec{Image: escapeImage(), Workspace: t.TempDir()}
	byTier := map[string]map[string]Outcome{}
	for _, tr := range tiersToRun(t) {
		res, err := RunInSandbox(ctx, tr.rt, tr.tier, sb, probes)
		if err != nil {
			t.Fatalf("tier %s: %v", tr.tier, err)
		}
		byTier[string(tr.tier)] = res
		for name, o := range res {
			if !o.Secure() {
				t.Errorf("VAULT PROBE NOT CLEAN: %s on %s → %s", name, tr.tier, o)
			}
		}
	}
	t.Logf("vault red-team: %v", byTier)
}
