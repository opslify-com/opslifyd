package daemon

import (
	"context"
	"errors"
	"net/http"

	"github.com/opslify-com/opslifyd/internal/backends"
	"github.com/opslify-com/opslifyd/internal/broker"
	"github.com/opslify-com/opslifyd/internal/hcvault"
)

// F9.1 external secret backend surface. Like every secret route it is
// credential-free by construction: a backend is described by address, auth
// method and health, never by its token or secret-id, and no route reads a
// secret value.

// BackendAdmin is the operator surface over external backends.
type BackendAdmin interface {
	List(ctx context.Context) ([]backends.View, error)
	Test(ctx context.Context, name string) ([]broker.TestStep, error)
	Add(ctx context.Context, c hcvault.Config) (backends.View, []broker.TestStep, error)
	Remove(ctx context.Context, name string, force bool) (map[string][]broker.Consumer, error)
}

// maxBackendBody bounds a backend definition; it holds no value, only config.
const maxBackendBody = 16 << 10

func (d *Daemon) registerBackendRoutes(mux *http.ServeMux) {
	if d.backends == nil {
		return
	}
	mux.HandleFunc("GET /"+APIVersion+"/backends", d.handleBackendList)
	mux.HandleFunc("POST /"+APIVersion+"/backends", d.handleBackendAdd)
	mux.HandleFunc("POST /"+APIVersion+"/backends/{name}/test", d.handleBackendTest)
	mux.HandleFunc("DELETE /"+APIVersion+"/backends/{name}", d.handleBackendRemove)
}

func (d *Daemon) handleBackendList(w http.ResponseWriter, r *http.Request) {
	views, err := d.backends.List(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, views)
}

type backendTestResponse struct {
	Backend string            `json:"backend"`
	OK      bool              `json:"ok"`
	Steps   []broker.TestStep `json:"steps"`
}

func allOK(steps []broker.TestStep) bool {
	for _, s := range steps {
		if !s.OK {
			return false
		}
	}
	return len(steps) > 0
}

func (d *Daemon) handleBackendTest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	steps, err := d.backends.Test(r.Context(), name)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, backendTestResponse{Backend: name, OK: allOK(steps), Steps: steps})
}

type backendAddResponse struct {
	Backend backends.View     `json:"backend"`
	Steps   []broker.TestStep `json:"steps"`
}

func (d *Daemon) handleBackendAdd(w http.ResponseWriter, r *http.Request) {
	var c hcvault.Config
	if err := decodeJSONLimit(r, &c, maxBackendBody); err != nil {
		writeAPIError(w, http.StatusBadRequest, "input", err.Error())
		return
	}
	view, steps, err := d.backends.Add(r.Context(), c)
	if errors.Is(err, backends.ErrTestFailed) {
		// The steps say which part failed (reach, authenticate, token); return
		// them so the CLI can show them, with nothing saved.
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": err.Error(), "layer": "cred", "steps": steps,
		})
		return
	}
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, backendAddResponse{Backend: view, Steps: steps})
}

type backendRemoveResponse struct {
	Removed    string                       `json:"removed"`
	Referenced map[string][]broker.Consumer `json:"referenced,omitempty"`
}

func (d *Daemon) handleBackendRemove(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	force := r.URL.Query().Get("force") == "true"
	refs, err := d.backends.Remove(r.Context(), name, force)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, backendRemoveResponse{Removed: name, Referenced: refs})
}

func writeBackendError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, broker.ErrUnknownBackend), errors.Is(err, broker.ErrNotFound):
		writeAPIError(w, http.StatusNotFound, "cred", err.Error())
	case errors.Is(err, broker.ErrExists), errors.Is(err, broker.ErrInUse):
		writeAPIError(w, http.StatusConflict, "cred", err.Error())
	case errors.Is(err, broker.ErrInvalidInput):
		writeAPIError(w, http.StatusBadRequest, "input", err.Error())
	default:
		writeAPIError(w, http.StatusInternalServerError, "cred", err.Error())
	}
}
