package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/opslify-com/opslifyd/internal/backends"
	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/daemon"
	"github.com/opslify-com/opslifyd/internal/hcvault"
	"github.com/spf13/cobra"
)

// backendCmd is the F9.1 operator surface over external secret backends.
func backendCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backend",
		Short: "Manage external secret backends (add, ls, rm, test)",
		Long: "An external backend is a secret manager opslifyd READS from — HashiCorp Vault\n" +
			"or OpenBao. Address its secrets as <backend>:<path>[#field] in policy creds,\n" +
			"egress rules and connections, e.g. vault:kv/data/ci/gitlab#token.\n\n" +
			"opslifyd logs in with its own machine identity (AppRole, JWT, Kubernetes).\n" +
			"The backend's own credential (AppRole secret-id, static token) is stored in\n" +
			"the LOCAL vault and named here by ref — never passed on the command line.\n" +
			"Backends are daemon config (backends.yaml beside config.yaml); a policy or\n" +
			"workspace file cannot define one.",
	}
	cmd.AddCommand(backendAddCmd(), backendLsCmd(), backendRmCmd(), backendTestCmd())
	return cmd
}

func backendAddCmd() *cobra.Command {
	var (
		socket string
		c      hcvault.Config
	)
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Add a Vault/OpenBao backend (tested before it is saved)",
		Example: "  opslify secrets add vault/approle-secret-id < secret-id.txt\n" +
			"  opslify backend add vault --address https://vault.example:8200 \\\n" +
			"      --auth approle --role-id 0a1b-... --secret-id-ref vault/approle-secret-id\n\n" +
			"  opslify backend add vault --address https://vault.internal:8200 \\\n" +
			"      --auth kubernetes --role opslifyd",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c.Name = args[0]
			out, failed, err := newClient(socket).addBackend(cmd.Context(), c)
			w := cmd.OutOrStdout()
			if failed != nil {
				printSteps(w, failed)
				return err
			}
			if err != nil {
				return err
			}
			printSteps(w, out.Steps)
			fmt.Fprintf(w, "added backend %s (%s, %s auth); address refs as %s:<path>[#field]\n",
				out.Backend.Name, out.Backend.Kind, out.Backend.AuthMethod, out.Backend.Name)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&socket, "socket", daemon.DefaultSocketPath, "daemon Unix socket path")
	f.StringVar(&c.Kind, "kind", hcvault.KindVault, "backend kind (vault, openbao)")
	f.StringVar(&c.Address, "address", "", "https://host:port of the active node or load balancer")
	f.StringVar(&c.Namespace, "namespace", "", "Vault Enterprise / HCP namespace")
	f.StringVar(&c.CACert, "ca-cert", "", "PEM CA bundle (path on the daemon host)")
	f.StringVar(&c.TLSServerName, "tls-server-name", "", "TLS server name override")
	f.StringVar(&c.Timeout, "timeout", "", "per-request timeout (default 10s, max 60s)")
	f.StringVar(&c.Auth.Method, "auth", "", "auth method: approle, jwt, kubernetes, token")
	f.StringVar(&c.Auth.Mount, "auth-mount", "", "auth mount path (default: the method name)")
	f.StringVar(&c.Auth.RoleID, "role-id", "", "AppRole role-id")
	f.StringVar(&c.Auth.SecretIDRef, "secret-id-ref", "", "LOCAL vault ref holding the AppRole secret-id")
	f.BoolVar(&c.Auth.SecretIDWrapped, "secret-id-wrapped", false, "the secret-id ref holds a response-wrapping token")
	f.StringVar(&c.Auth.Role, "role", "", "jwt / kubernetes role")
	f.StringVar(&c.Auth.TokenPath, "token-path", "", "jwt / service-account token file on the daemon host")
	f.StringVar(&c.Auth.TokenRef, "token-ref", "", "LOCAL vault ref holding a static token (needs --allow-static-token)")
	f.BoolVar(&c.AllowStaticToken, "allow-static-token", false, "permit --auth token (root tokens are refused regardless)")
	f.BoolVar(&c.InsecureDev, "insecure-dev", false, "permit http:// to a LOOPBACK dev server only")
	return cmd
}

func backendLsCmd() *cobra.Command {
	var socket string
	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List backends with health, token lifetime and reference counts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			views, err := newClient(socket).listBackends(cmd.Context())
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "NAME\tKIND\tADDRESS\tAUTH\tSTATUS\tTOKEN\tREFS")
			var warnings []string
			for _, v := range views {
				status, token := "ok", "-"
				if v.Health != nil {
					status = v.Health.Status
					if v.Health.Detail != "" && status != broker.HealthOK {
						status += " (" + v.Health.Detail + ")"
					}
					if !v.Health.TokenExpiresAt.IsZero() {
						token = time.Until(v.Health.TokenExpiresAt).Round(time.Second).String()
					}
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\n", v.Name, v.Kind, orDash(v.Address), v.AuthMethod, status, token, v.References)
				if v.StaticToken {
					warnings = append(warnings, fmt.Sprintf("warning: backend %s uses a static token; prefer approle, jwt or kubernetes", v.Name))
				}
			}
			if err := tw.Flush(); err != nil {
				return err
			}
			for _, w := range warnings {
				fmt.Fprintln(cmd.OutOrStdout(), w)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&socket, "socket", daemon.DefaultSocketPath, "daemon Unix socket path")
	return cmd
}

func backendTestCmd() *cobra.Command {
	var socket string
	cmd := &cobra.Command{
		Use:   "test <name>",
		Short: "Reach, authenticate and check the token; reports which step failed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := newClient(socket).testBackend(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			printSteps(cmd.OutOrStdout(), out.Steps)
			if !out.OK {
				return fmt.Errorf("backend %s failed its test", args[0])
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&socket, "socket", daemon.DefaultSocketPath, "daemon Unix socket path")
	return cmd
}

func backendRmCmd() *cobra.Command {
	var (
		socket string
		force  bool
	)
	cmd := &cobra.Command{
		Use:   "rm <name>",
		Short: "Remove a backend (refused while a grant or connection references it)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := newClient(socket).removeBackend(cmd.Context(), args[0], force)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "removed backend %s\n", out.Removed)
			for ref, cs := range out.Referenced {
				fmt.Fprintf(cmd.OutOrStdout(), "  now unresolvable: %s (%s)\n", ref, broker.FormatConsumers(cs))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&socket, "socket", daemon.DefaultSocketPath, "daemon Unix socket path")
	cmd.Flags().BoolVar(&force, "force", false, "remove even though grants or connections still reference it")
	return cmd
}

func printSteps(w io.Writer, steps []broker.TestStep) {
	for _, s := range steps {
		mark := "ok  "
		if !s.OK {
			mark = "FAIL"
		}
		fmt.Fprintf(w, "  %s %-13s %s\n", mark, s.Name, s.Detail)
	}
}

// --- client -----------------------------------------------------------------

type backendAddResp struct {
	Backend backends.View     `json:"backend"`
	Steps   []broker.TestStep `json:"steps"`
}

type backendTestResp struct {
	OK    bool              `json:"ok"`
	Steps []broker.TestStep `json:"steps"`
}

type backendRemoveResp struct {
	Removed    string                       `json:"removed"`
	Referenced map[string][]broker.Consumer `json:"referenced"`
}

// backendCall performs one JSON request against /v1/backends.
func (c *client) backendCall(ctx context.Context, method, path string, in, out any, ok ...int) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return c.wireError(err)
	}
	defer resp.Body.Close()
	for _, code := range ok {
		if resp.StatusCode == code {
			return json.NewDecoder(resp.Body).Decode(out)
		}
	}
	return c.decodeError(resp)
}

func backendPath(name string, suffix string) (string, error) {
	seg, err := pathSeg("backend name", name)
	if err != nil {
		return "", err
	}
	return "/v1/backends/" + seg + suffix, nil
}

// addBackend returns the failed steps separately when the daemon refused the
// backend because it failed its test (HTTP 422), so they can be shown.
func (c *client) addBackend(ctx context.Context, cfg hcvault.Config) (backendAddResp, []broker.TestStep, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return backendAddResp{}, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/backends", bytes.NewReader(b))
	if err != nil {
		return backendAddResp{}, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return backendAddResp{}, nil, c.wireError(err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusCreated:
		var out backendAddResp
		return out, nil, json.NewDecoder(resp.Body).Decode(&out)
	case http.StatusUnprocessableEntity:
		var out struct {
			Error string            `json:"error"`
			Steps []broker.TestStep `json:"steps"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return backendAddResp{}, nil, err
		}
		return backendAddResp{}, out.Steps, fmt.Errorf("%s (nothing was saved)", strings.TrimSpace(out.Error))
	}
	return backendAddResp{}, nil, c.decodeError(resp)
}

func (c *client) listBackends(ctx context.Context) ([]backends.View, error) {
	var out []backends.View
	return out, c.backendCall(ctx, http.MethodGet, "/v1/backends", nil, &out, http.StatusOK)
}

func (c *client) testBackend(ctx context.Context, name string) (backendTestResp, error) {
	p, err := backendPath(name, "/test")
	if err != nil {
		return backendTestResp{}, err
	}
	var out backendTestResp
	return out, c.backendCall(ctx, http.MethodPost, p, nil, &out, http.StatusOK)
}

func (c *client) removeBackend(ctx context.Context, name string, force bool) (backendRemoveResp, error) {
	p, err := backendPath(name, "")
	if err != nil {
		return backendRemoveResp{}, err
	}
	if force {
		p += "?" + url.Values{"force": {"true"}}.Encode()
	}
	var out backendRemoveResp
	return out, c.backendCall(ctx, http.MethodDelete, p, nil, &out, http.StatusOK)
}
