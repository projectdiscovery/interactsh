package options

import (
	"time"

	"github.com/projectdiscovery/goflags"
)

type CLIServerOptions struct {
	Resolvers                goflags.StringSlice
	Config                   string
	Version                  bool
	Debug                    bool
	Domains                  goflags.StringSlice
	DnsPort                  int
	IPAddresses              goflags.StringSlice
	ListenIP                 string
	HttpPort                 int
	HttpsPort                int
	Hostmasters              []string
	LdapWithFullLogger       bool
	Eviction                 int
	NoEviction               bool
	EvictionStrategy         string
	Responder                bool
	Smb                      bool
	SmbPort                  int
	SmtpPort                 int
	SmtpsPort                int
	SmtpAutoTLSPort          int
	FtpPort                  int
	FtpsPort                 int
	LdapPort                 int
	Ftp                      bool
	Auth                     bool
	HTTPIndex                string
	HTTPDirectory            string
	Token                    string
	OriginURL                string
	RootTLD                  bool
	FTPDirectory             string
	SkipAcme                 bool
	DynamicResp              bool
	CorrelationIdLength      int
	CorrelationIdNonceLength int
	ScanEverywhere           bool
	CertificatePath          string
	CustomRecords            string
	PrivateKeyPath           string
	OriginIPHeader           string
	DiskStorage              bool
	DiskStoragePath          string
	// RedisURL, when set, switches the server to a Redis-backed storage
	// backend so multiple instances can share state behind a load balancer.
	// Disk storage flags are ignored when RedisURL is set.
	RedisURL                string
	RedisKeyPrefix          string
	EnablePprof             bool
	EnableMetrics           bool
	Verbose                 bool
	DisableUpdateCheck      bool
	NoVersionHeader         bool
	HeaderServer            string
	DefaultHTTPResponseFile string
	MaxBodySize             goflags.Size
	MaxHTTPConnections      int
	MaxSessionSize          goflags.Size
	Upload                  bool
	UploadDirectory         string
	UploadMaxFileSize       goflags.Size
	UploadMaxFiles          int
	UploadMaxTotalSize      goflags.Size
	UploadTTL               time.Duration
}
