package daemon

import (
	"os"
	"path/filepath"
)

// WorkspaceInitializer creates a project's workspace directory when the project
// is created, so its first workspace-mode sandbox has somewhere to mount.
type WorkspaceInitializer interface {
	// Init creates the project's workspace (and a repos/ directory for clones) if
	// it does not exist, and returns its path. An empty path means no workspace
	// root is configured, which is a valid deployment.
	Init(projectID string) (string, error)
}

// workspaceInitFS is the filesystem implementation.
//
// Nothing written here is a secret or executable: the workspace is a host
// directory mounted read-write into every sandbox for the project. Credentials
// never go in it — they stay in the secret backend and are injected at the
// broker's boundaries.
type workspaceInitFS struct {
	root   string
	lookup ProjectLookup
}

// NewWorkspaceInitializer returns an initializer over <root>/ws-<project>, or the
// project's own directory when it named one. nil when no root is configured.
func NewWorkspaceInitializer(root string, lookup ProjectLookup) WorkspaceInitializer {
	if root == "" {
		return nil
	}
	return &workspaceInitFS{root: root, lookup: lookup}
}

func (t *workspaceInitFS) Init(projectID string) (string, error) {
	dir := WorkspaceDirFor(t.lookup, t.root, projectID)
	if dir == "" {
		return "", nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "repos"), 0o755); err != nil {
		return "", err
	}
	return dir, nil
}
