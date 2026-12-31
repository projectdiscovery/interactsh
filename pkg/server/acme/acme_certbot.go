package acme

import (
	"context"
	"crypto/tls"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"go.uber.org/zap"
)

// DefaultResolvers trusted
var DefaultResolvers = []string{
	"1.1.1.1:53",
	"1.0.0.1:53",
	"8.8.8.8:53",
	"8.8.4.4:53",
}

// CleanupStorage perform cleanup routines tasks
func CleanupStorage() {
	// Cleaning creates lock files, which must not land in the working directory.
	if isRelativeFileStorage(certmagic.Default.Storage) {
		return
	}

	cleanupOptions := certmagic.CleanStorageOptions{OCSPStaples: true}
	_ = certmagic.CleanStorage(context.Background(), certmagic.Default.Storage, cleanupOptions)
}

type CertificateFiles struct {
	CertPath    string
	PrivKeyPath string
}

// isRelativeFileStorage reports whether storage keeps its files relative to the
// working directory.
func isRelativeFileStorage(storage certmagic.Storage) bool {
	fileStorage, ok := storage.(*certmagic.FileStorage)

	return ok && !filepath.IsAbs(fileStorage.Path)
}

// EnsureStorage keeps certificates out of the working directory. certmagic
// derives its default storage path from XDG_DATA_HOME, or from the home directory
// variables when that is unset. The path is relative when the variable it uses is
// relative or none is set. In that case, EnsureStorage makes
// home/.local/share/certmagic the default storage, and fails when home is not an
// absolute path.
func EnsureStorage(home string) error {
	if !isRelativeFileStorage(certmagic.Default.Storage) {
		return nil
	}

	if !filepath.IsAbs(home) {
		return errors.New("cannot find a directory to store certificates: set HOME, or XDG_DATA_HOME to an absolute path")
	}

	certmagic.Default.Storage = &certmagic.FileStorage{Path: filepath.Join(home, ".local", "share", "certmagic")}

	return nil
}

// NewCertmagicConfig creates and configures a *certmagic.Config for ACME DNS-01 challenge.
// The returned config can be reused across multiple HandleWildcardCertificates calls.
// It uses certmagic's default storage, so call EnsureStorage first.
func NewCertmagicConfig(email string, store *Provider, debug bool, customResolvers []string) (*certmagic.Config, error) {
	logger, err := zap.NewProduction()
	if err != nil {
		return nil, err
	}
	certmagic.DefaultACME.Agreed = true
	certmagic.DefaultACME.Email = email
	certmagic.DefaultACME.DNS01Solver = &certmagic.DNS01Solver{
		DNSManager: certmagic.DNSManager{
			DNSProvider: store,
			Resolvers: func() []string {
				if len(customResolvers) == 0 {
					return DefaultResolvers
				}
				return customResolvers
			}(),
		},
	}
	certmagic.DefaultACME.CA = certmagic.LetsEncryptProductionCA
	if debug {
		certmagic.DefaultACME.Logger = logger
	}
	certmagic.DefaultACME.DisableHTTPChallenge = true
	certmagic.DefaultACME.DisableTLSALPNChallenge = true

	cfg := certmagic.NewDefault()
	if debug {
		cfg.Logger = logger
	}
	return cfg, nil
}

// HandleWildcardCertificates handles ACME wildcard cert generation with DNS
// challenge using certmagic library from caddyserver.
func HandleWildcardCertificates(cfg *certmagic.Config, domain string) ([]tls.Certificate, []CertificateFiles, error) {
	originalDomain := strings.TrimPrefix(domain, "*.")

	var creating bool
	if !certAlreadyExists(cfg, &certmagic.DefaultACME, domain) {
		creating = true
		gologger.Info().Msgf("Requesting SSL Certificate for:  [%s, %s]", domain, originalDomain)
	} else {
		gologger.Info().Msgf("Loading existing SSL Certificate for:  [%s, %s]", domain, originalDomain)
	}

	// this obtains certificates or renews them if necessary
	if syncErr := cfg.ObtainCertSync(context.Background(), domain); syncErr != nil {
		return nil, nil, syncErr
	}

	obtainApexCertIfMissing(cfg, &certmagic.DefaultACME, originalDomain, cfg.ObtainCertSync)

	domains := []string{domain, originalDomain}
	if syncErr := cfg.ManageSync(context.Background(), domains); syncErr != nil {
		gologger.Error().Msgf("Could not manage certmagic certs: %s", syncErr)
	}

	if fileStorage, ok := cfg.Storage.(*certmagic.FileStorage); ok && creating {
		gologger.Info().Msgf("Successfully Created SSL Certificate at: %s", fileStorage.Path)
	}

	// attempts to extract certificates from caddy
	var (
		certs     []tls.Certificate
		certFiles []CertificateFiles
	)
	for _, domain := range domains {
		var retried, retriedWildcard bool
	retry_cert:
		certPath, privKeyPath, err := ExtractCaddyPaths(cfg, &certmagic.DefaultACME, domain)
		if err != nil {
			return nil, nil, err
		}
		certFiles = append(certFiles, CertificateFiles{CertPath: certPath, PrivKeyPath: privKeyPath})
		cert, err := tls.LoadX509KeyPair(certPath, privKeyPath)
		if err != nil {
			if !retried {
				retried = true
				// wait I/O to sync
				time.Sleep(5 * time.Second)
				goto retry_cert
			}
			if !retriedWildcard {
				retriedWildcard = true
				// wait I/O to sync
				time.Sleep(5 * time.Second)
				// attempt to load the domain as wildcard
				domain = fmt.Sprintf("wildcard_.%s", domain)
				goto retry_cert
			}
		}
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, cert)
	}

	return certs, certFiles, nil
}

// obtainApexCertIfMissing calls obtain for the apex domain when no cert is
// cached yet. ManageSync alone is unreliable for apex issuance when a wildcard
// cert for the same base domain was just obtained: both challenges share the
// same _acme-challenge TXT record, and Let's Encrypt returns "order pending,
// authorizations remaining" when the finalization races the prior DNS-01 flow.
// Extracted as a separate function to allow unit testing without a real ACME server.
func obtainApexCertIfMissing(cfg *certmagic.Config, issuer certmagic.Issuer, domain string, obtain func(context.Context, string) error) {
	if certAlreadyExists(cfg, issuer, domain) {
		return
	}
	if err := obtain(context.Background(), domain); err != nil {
		gologger.Warning().Msgf("Could not obtain apex certificate for %s: %s", domain, err)
	}
}

// certAlreadyExists returns true if a cert already exists
func certAlreadyExists(cfg *certmagic.Config, issuer certmagic.Issuer, domain string) bool {
	issuerKey := issuer.IssuerKey()
	certKey := certmagic.StorageKeys.SiteCert(issuerKey, domain)
	keyKey := certmagic.StorageKeys.SitePrivateKey(issuerKey, domain)
	metaKey := certmagic.StorageKeys.SiteMeta(issuerKey, domain)
	return cfg.Storage.Exists(context.Background(), certKey) &&
		cfg.Storage.Exists(context.Background(), keyKey) &&
		cfg.Storage.Exists(context.Background(), metaKey)
}

// ExtractCaddyPaths attempts to extract cert and private key through the layers of abstractions from the domain name
func ExtractCaddyPaths(cfg *certmagic.Config, issuer certmagic.Issuer, domain string) (certPath, privKeyPath string, err error) {
	issuerKey := issuer.IssuerKey()
	certId := certmagic.StorageKeys.SiteCert(issuerKey, domain)
	keyId := certmagic.StorageKeys.SitePrivateKey(issuerKey, domain)
	// we need to coerce the storage to file system one to be able to obtain access to the typed methods
	if cfgStorage, ok := cfg.Storage.(*certmagic.FileStorage); ok {
		certPath = cfgStorage.Filename(certId)
		privKeyPath = cfgStorage.Filename(keyId)
	}
	if certPath != "" && privKeyPath != "" {
		return
	}
	err = errors.New("couldn't extract cert and private key paths")
	return
}
