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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	cosignopts "github.com/sigstore/cosign/v3/cmd/cosign/cli/options"
	"github.com/sigstore/gitsign/pkg/git"
	"github.com/sigstore/rekor/pkg/generated/models"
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

// oidcIssuerOID is Fulcio's OIDC issuer extension, which
// cosign.CertExtensions.GetIssuer reads.
var oidcIssuerOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}

func testCert(t *testing.T, emails []string, uris []string, issuer string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		Subject:        pkix.Name{CommonName: "test"},
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(time.Hour),
		EmailAddresses: emails,
	}
	if issuer != "" {
		tmpl.ExtraExtensions = []pkix.Extension{
			{Id: oidcIssuerOID, Value: []byte(issuer)},
		}
	}
	for _, u := range uris {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", u, err)
		}
		tmpl.URIs = append(tmpl.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestPrintSummary_GoodSignatureLine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		emails []string
		uris   []string
		issuer string
		want   string
	}{
		{
			name:   "single email",
			emails: []string{"user@example.com"},
			issuer: "https://github.com/login/oauth",
			want:   "gitsign: Good signature from user@example.com (https://github.com/login/oauth)\n",
		},
		{
			name:   "multiple SANs",
			emails: []string{"user@example.com"},
			uris:   []string{"https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main"},
			issuer: "https://token.actions.githubusercontent.com",
			want:   "gitsign: Good signature from user@example.com, https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main (https://token.actions.githubusercontent.com)\n",
		},
		{
			name:   "no issuer extension",
			emails: []string{"user@example.com"},
			want:   "gitsign: Good signature from user@example.com\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := int64(42)
			summary := &git.VerificationSummary{
				Cert:     testCert(t, tc.emails, tc.uris, tc.issuer),
				LogEntry: &models.LogEntryAnon{LogIndex: &idx},
			}
			var buf bytes.Buffer
			PrintSummary(&buf, summary)

			var got string
			for _, line := range strings.SplitAfter(buf.String(), "\n") {
				if strings.HasPrefix(line, "gitsign: Good signature from ") {
					got = line
				}
			}
			if got != tc.want {
				t.Errorf("Good signature line:\n got: %q\nwant: %q\nfull output:\n%s", got, tc.want, buf.String())
			}
		})
	}
}
