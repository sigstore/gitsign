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

package verify

import (
	"errors"
	"io"
	"strings"
	"testing"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	cosignopts "github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/gitsign/pkg/git"
	"github.com/spf13/cobra"
)

// TestRun_RejectsUnsupportedSignatureType confirms the sentinel is wrapped
// so callers can errors.Is on it. End-to-end coverage of the GHSA
// trust-confusion attack lives in
// internal/gitsign/invalid_object_test.go::TestDuplicateTreeTrustConfusion.
func TestRun_RejectsUnsupportedSignatureType(t *testing.T) {
	tmpDir := t.TempDir()
	repo, err := gogit.PlainInit(tmpDir, false)
	if err != nil {
		t.Fatalf("PlainInit: %v", err)
	}

	// Well-formed commit but with a PGP SIGNATURE (not SIGNED MESSAGE) in gpgsig.
	raw := []byte(`tree b333504b8cf3d9c314fed2cc242c5c38e89534a5
author Alice <alice@example.com> 1700000000 +0000
committer Alice <alice@example.com> 1700000000 +0000
gpgsig -----BEGIN PGP SIGNATURE-----
 ZmFrZQ==
 -----END PGP SIGNATURE-----

hi
`)

	obj := repo.Storer.NewEncodedObject()
	obj.SetType(plumbing.CommitObject)
	w, err := obj.Writer()
	if err != nil {
		t.Fatalf("obj.Writer: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	h, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		t.Fatalf("SetEncodedObject: %v", err)
	}

	t.Chdir(tmpDir)

	opts := &options{}
	err = opts.Run(io.Discard, []string{h.String()})
	if !errors.Is(err, git.ErrUnsupportedSignatureType) {
		t.Fatalf("want error wrapping ErrUnsupportedSignatureType, got %v", err)
	}
}

// TestDefaultCertIdentity confirms verify defaults --certificate-identity to
// the target commit's committer email when the caller didn't set
// --certificate-identity or --certificate-identity-regexp explicitly, and
// leaves an explicit setting alone. See
// https://github.com/sigstore/gitsign/issues/293.
func TestDefaultCertIdentity(t *testing.T) {
	tmpDir := t.TempDir()
	repo, err := gogit.PlainInit(tmpDir, false)
	if err != nil {
		t.Fatalf("PlainInit: %v", err)
	}

	raw := []byte(`tree b333504b8cf3d9c314fed2cc242c5c38e89534a5
author Alice <alice@example.com> 1700000000 +0000
committer Alice <alice@example.com> 1700000000 +0000

hi
`)
	obj := repo.Storer.NewEncodedObject()
	obj.SetType(plumbing.CommitObject)
	w, err := obj.Writer()
	if err != nil {
		t.Fatalf("obj.Writer: %v", err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	h, err := repo.Storer.SetEncodedObject(obj)
	if err != nil {
		t.Fatalf("SetEncodedObject: %v", err)
	}

	t.Run("empty identity defaults to committer email", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{}
		defaultCertIdentity(opts, repo, h)
		if want := "alice@example.com"; opts.CertIdentity != want {
			t.Errorf("CertIdentity = %q, want %q", opts.CertIdentity, want)
		}
	})

	t.Run("explicit identity is not overwritten", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{CertIdentity: "bob@example.com"}
		defaultCertIdentity(opts, repo, h)
		if want := "bob@example.com"; opts.CertIdentity != want {
			t.Errorf("CertIdentity = %q, want unchanged %q", opts.CertIdentity, want)
		}
	})

	t.Run("explicit identity-regexp suppresses the default", func(t *testing.T) {
		opts := &cosignopts.CertVerifyOptions{CertIdentityRegexp: ".*@example.com"}
		defaultCertIdentity(opts, repo, h)
		if opts.CertIdentity != "" {
			t.Errorf("CertIdentity = %q, want empty when CertIdentityRegexp is set", opts.CertIdentity)
		}
	})
}

// TestNew_IdentityFlagUsage confirms the identity flags' help describes the
// committer-email default instead of cosign's "must be set" text, which
// stopped being true for gitsign verify when defaultCertIdentity was added.
func TestNew_IdentityFlagUsage(t *testing.T) {
	// The replacement depends on cosign's exact wording: if cosign rewords
	// the sentence, fail here so the override gets updated.
	cosignCmd := &cobra.Command{}
	(&cosignopts.CertVerifyOptions{}).AddFlags(cosignCmd)

	cmd := New(nil)
	for _, name := range []string{"certificate-identity", "certificate-identity-regexp"} {
		cf := cosignCmd.Flags().Lookup(name)
		if cf == nil || !strings.Contains(cf.Usage, cosignIdentityRequiredUsage) {
			t.Fatalf("cosign's --%s usage no longer contains %q; update the override in New", name, cosignIdentityRequiredUsage)
		}
		f := cmd.Flags().Lookup(name)
		if f == nil {
			t.Fatalf("flag --%s not found", name)
		}
		if strings.Contains(f.Usage, "must be set") {
			t.Errorf("--%s usage still says an identity flag must be set: %q", name, f.Usage)
		}
		if !strings.Contains(f.Usage, identityDefaultUsage) {
			t.Errorf("--%s usage doesn't describe the committer email default: %q", name, f.Usage)
		}
	}
	if !strings.Contains(cmd.Long, "committer email") {
		t.Errorf("verify's long help doesn't describe the committer email default: %q", cmd.Long)
	}
}
