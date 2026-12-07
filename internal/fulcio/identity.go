//
// Copyright 2022 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fulcio

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sigstore/cosign/v3/pkg/providers"
	"github.com/sigstore/gitsign/internal/cache"
	"github.com/sigstore/gitsign/internal/cache/keyring"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/internal/fulcio/fulcioroots"
	"github.com/sigstore/gitsign/internal/signerverifier"
	"github.com/sigstore/gitsign/internal/sigstore/compat"
	"github.com/sigstore/gitsign/pkg/fulcio"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore/pkg/oauth"
	"github.com/sigstore/sigstore/pkg/oauthflow"
	"github.com/sigstore/sigstore/pkg/signature"
	"golang.org/x/oauth2"
)

// PrivateKey defines the [crypto.PrivateKey] interface. This should be true for all PrivateKeys.
type PrivateKey interface {
	crypto.PrivateKey
	Public() crypto.PublicKey
}

type Identity struct {
	PrivateKey crypto.PrivateKey
	CertPEM    []byte
	ChainPEM   []byte
}

func NewIdentity(ctx context.Context, cfg *config.Config, in io.Reader, out io.Writer) (*Identity, error) {
	cacheClient := cacheFromConfig(ctx, cfg, out)
	if cacheClient != nil {
		priv, cert, chain, err := cacheClient.GetCredentials(ctx, cfg)
		if err == nil {
			return &Identity{
				PrivateKey: priv,
				CertPEM:    cert,
				ChainPEM:   chain,
			}, nil
		}
		// Only print unexpected errors - a plain cache miss (e.g. first
		// use) is normal. Either way fall through to normal OIDC.
		if !errors.Is(err, cache.ErrNotFound) {
			fmt.Fprintf(out, "error getting cached creds: %v\n", err) // nolint:errcheck
		}
	}

	idf := &IdentityFactory{
		in:  in,
		out: out,
	}
	id, err := idf.NewIdentity(ctx, cfg)
	if err != nil {
		return nil, err
	}

	if cacheClient != nil {
		if err := id.CacheCert(ctx, cacheClient); err != nil {
			fmt.Fprintf(out, "error storing identity in cache: %v\n", err) // nolint:errcheck
		}
	}

	return id, nil
}

// cacheFromConfig returns the configured credential cache, or nil if caching
// is disabled or can't be set up. Cache setup problems (bad mode, unreachable
// daemon, root loading) are reported but never fail signing - gitsign falls
// back to the normal OIDC flow.
func cacheFromConfig(ctx context.Context, cfg *config.Config, out io.Writer) cache.Cache {
	c, err := newCacheClient(ctx, cfg)
	if err != nil {
		fmt.Fprintf(out, "error setting up credential cache, continuing without it: %v\n", err) // nolint:errcheck
		// Return an untyped nil: c may hold a typed nil (e.g. *cache.Client).
		return nil
	}
	return c
}

// newCacheClient returns the credential cache backend selected by the config,
// or nil if credential caching is disabled.
func newCacheClient(ctx context.Context, cfg *config.Config) (cache.Cache, error) {
	switch strings.ToLower(cfg.CredentialCacheMode) {
	case "system":
		roots, intermediates, err := fulcioroots.NewFromConfig(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("error loading certificate roots: %w", err)
		}
		return &keyring.Cache{
			Roots:         roots,
			Intermediates: intermediates,
			Config:        cfg,
		}, nil
	case "", "socket":
		if cfg.CredentialCache == "" {
			if cfg.CredentialCacheMode == "" {
				return nil, nil
			}
			return nil, fmt.Errorf("credential cache mode %q requires a socket path (set GITSIGN_CREDENTIAL_CACHE)", cfg.CredentialCacheMode)
		}
		roots, intermediates, err := fulcioroots.NewFromConfig(ctx, cfg)
		if err != nil {
			return nil, fmt.Errorf("error loading certificate roots: %w", err)
		}
		return cache.NewClient(cfg.CredentialCache, cfg, roots, intermediates)
	default:
		return nil, fmt.Errorf("unknown credential cache mode %q (expected one of: system, socket)", cfg.CredentialCacheMode)
	}
}

// Certificate gets the identity's certificate.
func (i *Identity) Certificate() (*x509.Certificate, error) {
	p, _ := pem.Decode(i.CertPEM)
	cert, err := x509.ParseCertificate(p.Bytes)
	return cert, err
}

// CertificateChain attempts to get the identity's full certificate chain.
func (i *Identity) CertificateChain() ([]*x509.Certificate, error) {
	p, _ := pem.Decode(i.ChainPEM)
	chain, err := x509.ParseCertificates(p.Bytes)
	if err != nil {
		return nil, err
	}
	// the cert itself needs to be appended to the chain
	cert, err := i.Certificate()
	if err != nil {
		return nil, err
	}

	return append([]*x509.Certificate{cert}, chain...), nil
}

// Signer gets a crypto.Signer that uses the identity's private key.
func (i *Identity) Signer() (crypto.Signer, error) {
	sv, err := i.SignerVerifier()
	if err != nil {
		return nil, err
	}
	s, ok := sv.SignerVerifier.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("could not use signer %T as crypto.Signer", sv)
	}
	return s, nil
}

// Keypair returns a sigstore-go sign.Keypair backed by the identity's signer,
// for use with the bundle signing path.
func (i *Identity) Keypair() (sign.Keypair, error) {
	s, err := i.Signer()
	if err != nil {
		return nil, err
	}
	return compat.NewKeypair(s)
}

// Delete deletes this identity from the system.
func (i *Identity) Delete() error {
	// Does nothing - keys are ephemeral
	return nil
}

// Close any manually managed memory held by the Identity.
func (i *Identity) Close() {
	// noop
}

func (i *Identity) PublicKey() (crypto.PublicKey, error) {
	pk, ok := i.PrivateKey.(PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key does not implement public key method")
	}
	return pk.Public(), nil
}

func (i *Identity) SignerVerifier() (*signerverifier.CertSignerVerifier, error) {
	sv, err := signature.LoadSignerVerifier(i.PrivateKey, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("error creating SignerVerifier: %w", err)
	}

	return &signerverifier.CertSignerVerifier{
		SignerVerifier: sv,
		Cert:           i.CertPEM,
		Chain:          i.ChainPEM,
	}, nil
}

func (i *Identity) CacheCert(ctx context.Context, cacheClient cache.Cache) error {
	return cacheClient.StoreCert(ctx, i.PrivateKey, i.CertPEM, i.ChainPEM)
}

// IdentityFactory holds reusable values for configuring how identities are created.
// Values set here are not expected to change per-request.
type IdentityFactory struct {
	in  io.Reader
	out io.Writer
}

func NewIdentityFactory(in io.Reader, out io.Writer) *IdentityFactory {
	return &IdentityFactory{
		in:  in,
		out: out,
	}
}

// tokenGetter builds the OIDC TokenGetter for the configured auth flow. This is
// the same flow gitsign uses when exchanging an OIDC token for a Fulcio signing
// certificate, factored out so it can be reused (e.g. by "gitsign debug token")
// to obtain the raw OIDC token on its own.
func (f *IdentityFactory) tokenGetter(ctx context.Context, cfg *config.Config) (oauthflow.TokenGetter, error) {
	clientID := cfg.ClientID

	// Autoclose only works if we don't go through the identity selection page
	// (otherwise it'll show a countdown timer that doesn't work)
	if cfg.ConnectorID == "" {
		cfg.Autoclose = false
	}
	html, err := oauth.GetInteractiveSuccessHTML(cfg.Autoclose, cfg.AutocloseTimeout)
	if err != nil {
		fmt.Println("error getting interactive success html, using static default", err)
		html = oauth.InteractiveSuccessHTML
	}
	flow := &oauthflow.InteractiveIDTokenGetter{
		HTMLPage: html,
		Input:    f.in,
		Output:   f.out,
	}
	if cfg.ConnectorID != "" {
		flow.ExtraAuthURLParams = []oauth2.AuthCodeOption{oauthflow.ConnectorIDOpt(cfg.ConnectorID)}
	}
	// If a custom URL opener command is configured, open the login URL with it
	// instead of the platform default browser.
	if cfg.URLOpener != "" {
		open, err := newCommandURLOpener(cfg.URLOpener)
		if err != nil {
			return nil, err
		}
		flow.BrowserOpener = open
	}

	var authFlow oauthflow.TokenGetter = flow

	// If enabled, try OIDC token providers to get a token. unless the token provider is "interactive" (in which case always do default interactive flow).
	var provider providers.Interface
	switch {
	case cfg.TokenProvider == "" && providers.Enabled(ctx):
		// If no token provider is set, look for any available provider to use.
		provider = defaultFlowProvider{}
	case cfg.TokenProvider == "device":
		// Special-case: use the OAuth 2.0 device authorization grant (RFC 8628)
		// directly via the sigstore oauthflow package. The user opens the
		// printed verification URL on any browser (phone, laptop, anywhere) to
		// complete OAuth consent; the SSH session itself never needs a browser,
		// port forward, or localhost callback. Useful on remote/headless dev
		// hosts where the interactive flow can't open a browser locally.
		fmt.Fprintln(f.out, "using device authorization flow") // nolint:errcheck
		device := oauthflow.NewDeviceFlowTokenGetterForIssuer(cfg.Issuer)
		// The getter prints the verification code and URL to stdout by
		// default. Under git, stdout is where the signature is read from, so
		// the prompt would never reach the user. Print it where the rest of
		// the flow's output goes.
		device.MessagePrinter = func(s string) {
			fmt.Fprintln(f.out, s) // nolint:errcheck
		}
		authFlow = device
	case cfg.TokenProvider != "" && cfg.TokenProvider != "interactive":
		fmt.Fprintln(f.out, "using token provider", cfg.TokenProvider) // nolint:errcheck

		// If a token provider is explicitly set always use it, unless it's "interactive",
		// which means always use the default interactive flow.
		p, err := providers.ProvideFrom(ctx, cfg.TokenProvider)
		if err != nil {
			return nil, fmt.Errorf("error getting token provider %q: %w", cfg.TokenProvider, err)
		}
		provider = p
	}
	if provider != nil {
		idToken, err := provider.Provide(ctx, clientID)
		if err != nil {
			fmt.Fprintln(f.out, "error getting id token:", err) // nolint:errcheck
			return nil, fmt.Errorf("error getting id token: %w", err)
		}
		authFlow = &oauthflow.StaticTokenGetter{RawToken: idToken}
	}

	return authFlow, nil
}

// GetToken runs the configured OIDC auth flow and returns the resulting ID
// token. This is the same token gitsign exchanges for a Fulcio signing
// certificate.
func (f *IdentityFactory) GetToken(ctx context.Context, cfg *config.Config) (*oauthflow.OIDCIDToken, error) {
	authFlow, err := f.tokenGetter(ctx, cfg)
	if err != nil {
		return nil, err
	}
	clientSecret, err := cfg.ClientSecret()
	if err != nil {
		return nil, err
	}
	return oauthflow.OIDConnect(cfg.Issuer, cfg.ClientID, clientSecret, cfg.RedirectURL, authFlow)
}

func (f *IdentityFactory) NewIdentity(ctx context.Context, cfg *config.Config) (*Identity, error) {
	clientID := cfg.ClientID

	clientSecret, err := cfg.ClientSecret()

	if err != nil {
		return nil, err
	}

	authFlow, err := f.tokenGetter(ctx, cfg)
	if err != nil {
		return nil, err
	}

	fmt.Fprintln(f.out, "Generating ephemeral keys...") // nolint:errcheck
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generating private key: %w", err)
	}

	client, err := fulcio.NewClient(cfg.Fulcio,
		fulcio.OIDCOptions{
			Issuer:       cfg.Issuer,
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  cfg.RedirectURL,
			TokenGetter:  authFlow,
		})
	if err != nil {
		return nil, fmt.Errorf("error creating Fulcio client: %w", err)
	}

	cert, err := client.GetCert(priv)
	if err != nil {
		fmt.Fprintln(f.out, "error getting signer:", err) // nolint:errcheck
		return nil, err
	}

	return &Identity{
		PrivateKey: priv,
		CertPEM:    cert.CertPEM,
		ChainPEM:   cert.ChainPEM,
	}, nil
}

type defaultFlowProvider struct{}

func (defaultFlowProvider) Enabled(ctx context.Context) bool {
	return providers.Enabled(ctx)
}

func (defaultFlowProvider) Provide(ctx context.Context, audience string) (string, error) {
	return providers.Provide(ctx, audience)
}
