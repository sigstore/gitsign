// Copyright 2026 The Sigstore Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package attest

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sigstore/gitsign/internal/config"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestRun_LinkedWorktreeResolvesHead(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available: %v", err)
	}

	mainDir := t.TempDir()
	worktreeDir := filepath.Join(t.TempDir(), "wt")
	runGit(t, mainDir, "init", "-q")
	runGit(t, mainDir, "config", "user.email", "test@example.com")
	runGit(t, mainDir, "config", "user.name", "Test")
	runGit(t, mainDir, "commit", "-q", "--allow-empty", "-m", "init")
	runGit(t, mainDir, "worktree", "add", "-q", worktreeDir)
	t.Chdir(worktreeDir)

	// An unknown token provider stops the command after HEAD is resolved,
	// before any OIDC or Fulcio network round trip.
	o := &options{Config: &config.Config{TokenProvider: "unknown"}}
	err := o.Run(context.Background())
	if err == nil {
		t.Fatal("Run() succeeded, want token provider error")
	}
	if strings.Contains(err.Error(), "repository head") {
		t.Fatalf("Run() failed to resolve HEAD in a linked worktree: %v", err)
	}
	if !strings.Contains(err.Error(), "token provider") {
		t.Fatalf("Run() error = %v, want token provider error", err)
	}
}
