package client

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/projectdiscovery/interactsh/pkg/settings"
	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	iputil "github.com/projectdiscovery/utils/ip"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/rs/xid"
	zbase32 "gopkg.in/corvus-ch/zbase32.v1"
	"gopkg.in/yaml.v3"
)

var errAuth = errors.New("couldn't authenticate to the server")

type State uint8

const (
	Idle State = iota
	Polling
	Closed
)

// Client is a client for communicating with interactsh server instance.
type Client struct {
	busy                     sync.RWMutex
	notesMu                  sync.RWMutex
	notes                    map[string]string
	State                    atomic.Value
	correlationID            string
	secretKey                string
	serverURL                *url.URL
	httpClient               *retryablehttp.Client
	privKey                  *rsa.PrivateKey
	pubKey                   *rsa.PublicKey
	quitChan                 chan struct{}
	quitKeepAliveChan        chan struct{}
	quitKeepAliveOnce        sync.Once
	keepAlive                sync.WaitGroup
	disableHTTPFallback      bool
	token                    string
	correlationIdLength      int
	CorrelationIdNonceLength int
	// capabilitiesKnown records that a registration response was received and
	// parsed, which is what makes the absence of a capabilities block meaningful.
	// A resumed session whose re-registration was refused because the session is
	// still alive never learns what the server offers, and "unknown" must not be
	// read as "the server offers nothing".
	capabilitiesKnown atomic.Bool
	// capabilities holds the *types.Capabilities advertised at registration.
	// Written from performRegistration, which the keep-alive goroutine also
	// calls, hence atomic.Value rather than a bare field.
	capabilities atomic.Value
	// logger is the logger the client reports through. It is never nil: New
	// falls back to gologger.DefaultLogger when the caller supplies none.
	logger *gologger.Logger
}

// Options contains configuration options for interactsh client
type Options struct {
	// ServerURL is the URL for the interactsh server.
	ServerURL string
	// Token if the server requires authentication
	Token string
	// DisableHTTPFallback determines if failed requests over https should not be retried over http
	DisableHTTPFallback bool
	// CorrelationIdLength of the preamble
	CorrelationIdLength int
	// CorrelationIdNonceLengthLength of the nonce
	CorrelationIdNonceLength int
	// HTTPClient use a custom http client. With INTERACTSH_TLS_VERIFY=true its
	// custom TLS dialers (DialTLSContext, DialTLS) are removed, so trust roots
	// and client certificates must be set in TLSClientConfig.
	HTTPClient *retryablehttp.Client
	// SessionInfo to resume an existing session
	SessionInfo *options.SessionInfo
	// keepAliveInterval to renew the session
	KeepAliveInterval time.Duration
	// Logger the client reports through. Defaults to gologger.DefaultLogger.
	Logger *gologger.Logger
}

// DefaultOptions is the default options for the interact client
var DefaultOptions = &Options{
	ServerURL:                "oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me",
	CorrelationIdLength:      settings.CorrelationIdLengthDefault,
	CorrelationIdNonceLength: settings.CorrelationIdNonceLengthDefault,
	Logger:                   gologger.DefaultLogger,
}

// verifyTLS returns a copy of t that verifies the server certificate. A custom
// TLS dialer, such as the fastdialer one of retryablehttp, ignores
// TLSClientConfig, so it is dropped: the copy dials with DialContext and does
// the TLS handshake itself. The copy has its own connection pool, so no
// connection from the old, unverified TLS setup is reused.
func verifyTLS(t *http.Transport) (*http.Transport, error) {
	if (t.DialTLSContext != nil || t.DialTLS != nil) && t.DialContext == nil && t.Dial == nil { //nolint:staticcheck // DialTLS and Dial are deprecated but still used
		return nil, errors.New("tls enforced - transport has a custom TLS dialer only")
	}
	verifying := t.Clone()
	verifying.DialTLSContext = nil
	verifying.DialTLS = nil //nolint:staticcheck // DialTLS is deprecated but still used
	if verifying.TLSClientConfig != nil {
		verifying.TLSClientConfig.InsecureSkipVerify = false
	}
	return verifying, nil
}

// verifyDrainTimeout bounds how long New reads the body of the TLS
// verification response before it gives up on reusing that connection
var verifyDrainTimeout = 5 * time.Second

// New creates a new client instance based on provided options
func New(options *Options) (*Client, error) {
	// if correlation id lengths and nonce are not specified fallback to default:
	if options.CorrelationIdLength == 0 {
		options.CorrelationIdLength = DefaultOptions.CorrelationIdLength
	}
	if options.CorrelationIdNonceLength == 0 {
		options.CorrelationIdNonceLength = DefaultOptions.CorrelationIdNonceLength
	}

	// Validate minimum lengths
	if options.CorrelationIdLength < settings.CorrelationIdLengthMinimum {
		return nil, fmt.Errorf("CorrelationIdLength must be at least %d", settings.CorrelationIdLengthMinimum)
	}
	if options.CorrelationIdNonceLength < settings.CorrelationIdNonceLengthMinimum {
		return nil, fmt.Errorf("CorrelationIdNonceLength must be at least %d", settings.CorrelationIdNonceLengthMinimum)
	}

	var httpclient *retryablehttp.Client
	if options.HTTPClient != nil {
		httpclient = options.HTTPClient
	} else {
		opts := retryablehttp.DefaultOptionsSpraying
		opts.Timeout = 10 * time.Second
		httpclient = retryablehttp.NewClient(opts)
	}

	// INTERACTSH_TLS_VERIFY enforces TLS (cleartext is a fatal error)
	tlsVerify := os.Getenv("INTERACTSH_TLS_VERIFY") == "true"
	if tlsVerify {
		var primaryTLS *tls.Config
		for i, c := range []*http.Client{httpclient.HTTPClient, httpclient.HTTPClient2} {
			if c == nil {
				continue
			}
			t, ok := c.Transport.(*http.Transport)
			if !ok {
				return nil, errors.New("could not get http transport")
			}
			verifying, err := verifyTLS(t)
			if err != nil {
				return nil, err
			}
			// the fallback client trusts the same roots as the primary one
			if i == 0 {
				primaryTLS = verifying.TLSClientConfig
			} else if primaryTLS != nil {
				// copy only the trust material: the fallback keeps its own ALPN settings
				if verifying.TLSClientConfig == nil {
					verifying.TLSClientConfig = &tls.Config{}
				}
				verifying.TLSClientConfig.RootCAs = primaryTLS.RootCAs
				verifying.TLSClientConfig.ServerName = primaryTLS.ServerName
				verifying.TLSClientConfig.Certificates = primaryTLS.Certificates
				verifying.TLSClientConfig.GetClientCertificate = primaryTLS.GetClientCertificate
			}
			c.Transport = verifying
		}
		if stringsutil.HasPrefixI(options.ServerURL, "http://") {
			return nil, errors.New("tls enforced - invalid URL with cleartext http")
		}
		interactshServerURL := options.ServerURL
		if !stringsutil.HasPrefixAnyI(interactshServerURL, "https://") {
			interactshServerURL = fmt.Sprintf("https://%s", interactshServerURL)
		}
		verifyCtx, cancelVerify := context.WithCancel(context.Background())
		verifyReq, err := http.NewRequestWithContext(verifyCtx, http.MethodGet, interactshServerURL, nil)
		if err != nil {
			cancelVerify()
			return nil, errkit.Wrap(err, "certificate verification failed")
		}
		resp, err := httpclient.HTTPClient.Do(verifyReq)
		if err != nil {
			cancelVerify()
			return nil, errkit.Wrap(err, "certificate verification failed")
		}
		// only the handshake matters: drain and close the body so the
		// connection goes back to the pool instead of staying open. A body
		// over 64 KiB, or one that stalls, is cut off and its connection
		// closed rather than reused, so New never blocks on it
		stopDrain := time.AfterFunc(verifyDrainTimeout, cancelVerify)
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		stopDrain.Stop()
		_ = resp.Body.Close()
		cancelVerify()
	}

	var correlationID, secretKey, token string

	if options.SessionInfo != nil {
		correlationID = options.SessionInfo.CorrelationID
		secretKey = options.SessionInfo.SecretKey
		token = options.SessionInfo.Token
	} else {
		// Use a privacy-preserving xid: keep the 4-byte timestamp prefix so the id
		// stays k-ordered and parseable, but randomize the trailing 8 bytes
		// (machine + pid + counter). Plain xid.New() leaks a stable per-machine
		// fingerprint (md5(hostname)[:3]) through every OAST callback, which is
		// observable by the target service and by third-party telemetry that
		// logs OAST traffic (see issue #1349).
		anonID, err := newAnonymousCorrelationID()
		if err != nil {
			return nil, errkit.Wrap(err, "could not generate correlation id")
		}
		correlationID = anonID
		if len(correlationID) > options.CorrelationIdLength {
			correlationID = correlationID[:options.CorrelationIdLength]
		}
		secretKey = uuid.New().String()
		token = options.Token
	}

	logger := options.Logger
	if logger == nil {
		logger = gologger.DefaultLogger
	}

	client := &Client{
		secretKey:                secretKey,
		correlationID:            correlationID,
		httpClient:               httpclient,
		token:                    token,
		disableHTTPFallback:      options.DisableHTTPFallback || tlsVerify,
		correlationIdLength:      options.CorrelationIdLength,
		CorrelationIdNonceLength: options.CorrelationIdNonceLength,
		logger:                   logger,
	}

	if options.SessionInfo != nil {
		if tlsVerify {
			if serverURL, err := parseServerURL(options.SessionInfo.ServerURL); err != nil || !strings.EqualFold(serverURL.Scheme, "https") || serverURL.Host == "" {
				return nil, errors.New("tls enforced - session server URL is not https")
			}
		}
		client.notes = maps.Clone(options.SessionInfo.Notes)
		privKey, err := x509.ParsePKCS1PrivateKey([]byte(options.SessionInfo.PrivateKey))
		if err != nil {
			return nil, errkit.Wrap(err, "failed to parse private key")
		}
		client.privKey = privKey
		pubKey, err := decodePublicKey(options.SessionInfo.PublicKey)
		if err != nil {
			return nil, errkit.Wrap(err, "failed to decode public key")
		}
		client.pubKey = pubKey
		registrationServerURL := options.SessionInfo.ServerURL
		if serverURL, err := parseServerURL(options.SessionInfo.ServerURL); err == nil {
			client.serverURL = serverURL
			registrationServerURL = serverURL.String()
		}
		// attempts to re-register - server will reject is already existing
		registrationRequest, err := encodeRegistrationRequest(options.SessionInfo.PublicKey, options.SessionInfo.SecretKey, options.SessionInfo.CorrelationID)
		if err != nil {
			return nil, err
		}
		// silently fails to re-register if the session is still alive
		_ = client.performRegistration(registrationServerURL, registrationRequest)
	} else {
		payload, err := client.initializeRSAKeys()
		if err != nil {
			return nil, errkit.Wrap(err, "could not initialize rsa keys")
		}

		if err := client.parseServerURLs(options.ServerURL, payload); err != nil {
			return nil, errkit.Wrap(err, "could not register to servers")
		}
	}

	// start a keep alive routine
	client.quitKeepAliveChan = make(chan struct{})
	if options.KeepAliveInterval > 0 {
		renewals := &failureRun{
			logf: func(format string, args ...any) {
				client.logger.Error().Msgf(format+"\n", args...)
			},
			failure: client.renewalFailureLine,
		}
		ticker := time.NewTicker(options.KeepAliveInterval)
		client.keepAlive.Add(1)
		go func() {
			defer client.keepAlive.Done()
			for {
				// exit if the client is closed
				if client.State.Load() == Closed {
					return
				}
				select {
				case <-ticker.C:
					// Close may have been called at the same moment as the tick
					select {
					case <-client.quitKeepAliveChan:
						ticker.Stop()
						return
					default:
					}
					// todo: internal logic needs a complete redesign
					pubKeyData, err := encodePublicKey(client.pubKey)
					if err != nil {
						client.logger.Error().Msgf("Could not encode the public key for the session renewal: %v; keep-alive stopped\n", err)
						return
					}
					// attempts to re-register - server will reject is already existing
					registrationRequest, err := encodeRegistrationRequest(pubKeyData, client.secretKey, client.correlationID)
					if err != nil {
						client.logger.Error().Msgf("Could not build the session renewal request: %v; keep-alive stopped\n", err)
						return
					}
					// A rejection means the session is still alive, and is expected. An attempt
					// that never reached the server is the failure that matters here, and it used
					// to be dropped together with the rejection.
					if reached, err := client.register(client.serverURL.String(), registrationRequest); reached {
						renewals.recovered()
					} else {
						renewals.failed(err)
					}
				case <-client.quitKeepAliveChan:
					ticker.Stop()
					return
				}
			}
		}()
	}

	return client, nil
}

// initializeRSAKeys does the one-time initialization for RSA crypto mechanism
// and returns the data payload for the client.
func (c *Client) initializeRSAKeys() ([]byte, error) {
	// Generate a 2048-bit private-key
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, errkit.Wrap(err, "could not generate rsa private key")
	}
	c.privKey = priv
	c.pubKey = &priv.PublicKey

	pubKeyData, err := encodePublicKey(c.pubKey)
	if err != nil {
		return nil, err
	}

	return encodeRegistrationRequest(pubKeyData, c.secretKey, c.correlationID)
}

func encodeRegistrationRequest(publicKey, secretkey, correlationID string) ([]byte, error) {
	register := types.RegisterRequest{
		PublicKey:     publicKey,
		SecretKey:     secretkey,
		CorrelationID: correlationID,
	}

	data, err := json.Marshal(register)
	if err != nil {
		return nil, errkit.Wrap(err, "could not marshal register request")
	}
	return data, nil
}

func encodePublicKey(pubKey *rsa.PublicKey) (string, error) {
	pubkeyBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return "", errkit.Wrap(err, "could not marshal public key")
	}
	pubkeyPem := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubkeyBytes,
	})

	encoded := base64.StdEncoding.EncodeToString(pubkeyPem)
	return encoded, nil
}

func decodePublicKey(data string) (*rsa.PublicKey, error) {
	decodedBytes, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return nil, err
	}

	pubkeyPem, _ := pem.Decode(decodedBytes)
	if pubkeyPem == nil {
		return nil, errors.New("failed to decode PEM block containing the public key")
	}

	pubKey, err := x509.ParsePKIXPublicKey(pubkeyPem.Bytes)
	if err != nil {
		return nil, err
	}

	if rsaPubKey, ok := pubKey.(*rsa.PublicKey); ok {
		return rsaPubKey, nil
	}

	return nil, errors.New("unsupported public key")
}

// parseServerURLs parses server url string. Multiple URLs are supported
// comma separated and a random one will be used on runtime.
//
// If the https scheme is not working, http is tried. url can be comma separated
// domains or full urls as well.
//
// If the first picked random domain doesn't work, the list of domains is iterated
// after being shuffled.
func (c *Client) parseServerURLs(serverURL string, payload []byte) error {
	if serverURL == "" {
		return errors.New("invalid server url provided")
	}

	values := strings.Split(serverURL, ",")
	registerFunc := func(_ int, value string) error {
		if !stringsutil.HasPrefixAny(value, "http://", "https://") {
			value = fmt.Sprintf("https://%s", value)
		}
		parsed, err := parseServerURL(value)
		if err != nil {
			return errkit.Wrap(err, "could not parse server URL")
		}
	makeReq:
		if err := c.performRegistration(parsed.String(), payload); err != nil {
			if !c.disableHTTPFallback && parsed.Scheme == "https" {
				parsed.Scheme = "http"
				c.logger.Verbose().Msgf("Could not register to %s: %s, retrying with http\n", parsed.String(), err)
				goto makeReq
			}
			return err
		}
		c.serverURL = parsed
		return nil
	}

	var registerErrors []error

	sliceutil.VisitRandom(values, func(index int, item string) error {
		if c.serverURL != nil {
			return errors.New("already registered")
		}
		err := registerFunc(index, item)
		if err != nil {
			c.logger.Verbose().Msgf("Could not register to %s: %s, retrying with remaining\n", item, err)
			registerErrors = append(registerErrors, err)
		}
		return nil
	})

	if c.serverURL == nil {
		return errors.Join(registerErrors...)
	}

	return nil
}

func parseServerURL(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return nil, err
	}

	for strings.HasSuffix(parsed.EscapedPath(), "/") {
		parsed.Path = strings.TrimSuffix(parsed.Path, "/")
		parsed.RawPath = strings.TrimSuffix(parsed.RawPath, "/")
	}

	return parsed, nil
}

// InteractionCallback is a callback function for a reported interaction
type InteractionCallback func(*types.Interaction)

// StartPolling the server each duration and returns any events
// that may have been captured by the collaborator server.
func (c *Client) StartPolling(duration time.Duration, callback InteractionCallback) error {
	switch c.State.Load() {
	case Polling:
		return errors.New("client is already polling")
	case Closed:
		return errors.New("client is closed")
	}
	if duration <= 0 {
		return errors.New("polling duration must be greater than zero")
	}

	c.State.Store(Polling)

	failures := &failureRun{
		logf: func(format string, args ...any) {
			c.logger.Error().Msgf(format+"\n", args...)
		},
		failure:  c.pollFailureLine,
		recovery: "Polling works again after %d failed attempt(s)",
	}

	ticker := time.NewTicker(duration)
	quitChan := make(chan struct{})
	c.quitChan = quitChan
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-quitChan:
				return
			default:
			}
			// exit if the client is not polling
			if c.State.Load() != Polling {
				return
			}
			select {
			case <-ticker.C:
				if err := c.getInteractions(callback); err != nil {
					failures.failed(err)
					continue
				}
				failures.recovered()
			case <-quitChan:
				return
			}
		}
	}()

	return nil
}

// duplicateRegistration is what the server answers when the correlation id is
// already registered. It is the one rejection that means the session is alive.
const duplicateRegistration = "already exists"

// redactedValue stands in for a credential removed from a log line.
const redactedValue = "[redacted]"

// pollFailureLine renders the line for a failed poll, keeping the two causes that
// callers rely on distinct from the rest.
func (c *Client) pollFailureLine(err error) string {
	cause := c.redactSessionValues(err.Error())
	switch {
	case errkit.Is(err, errAuth):
		return fmt.Sprintf("Could not authenticate to the server: %s; polling keeps trying", cause)
	case errkit.Is(err, storage.ErrCorrelationIdNotFound):
		return fmt.Sprintf("The correlation id was not found (probably evicted due to inactivity): %s", cause)
	default:
		return fmt.Sprintf("Could not poll interactions: %s; polling keeps trying", cause)
	}
}

// renewalFailureLine renders the line for a failed session renewal. The server
// URL is printed redacted: it may carry userinfo, and the log line must not.
func (c *Client) renewalFailureLine(err error) string {
	return fmt.Sprintf("Could not renew the session with %s: %s; keep-alive keeps trying",
		c.serverURL.Redacted(), c.redactSessionValues(err.Error()))
}

// redactSessionValues removes the session credentials from a message before it
// reaches a log. The poll request carries the correlation id and the secret key
// in its query string, and a transport error quotes the URL it failed on, so
// logging the error as it comes writes the secret somewhere it does not belong.
func (c *Client) redactSessionValues(message string) string {
	redact := func(value string) {
		if value == "" {
			return
		}
		// A transport error quotes the URL it failed on, so a value can appear
		// escaped there: %22 for a quote, + or %20 for a space, and so on.
		for _, form := range []string{value, url.QueryEscape(value), url.PathEscape(value)} {
			if form != "" {
				message = strings.ReplaceAll(message, form, redactedValue)
			}
		}
	}

	redact(c.secretKey)
	redact(c.correlationID)
	redact(c.token)
	if c.serverURL != nil && c.serverURL.User != nil {
		if password, ok := c.serverURL.User.Password(); ok {
			redact(password)
			// the form userinfo uses for a password containing a colon
			if userinfo := url.UserPassword("", password).String(); len(userinfo) > 2 {
				redact(strings.TrimSuffix(strings.TrimPrefix(userinfo, ":"), "@"))
			}
		}
	}
	return message
}

// failureRun reports the first failure of a run of failures, and the recovery
// when one follows. A poll or a keep-alive attempt that fails on every tick used
// to be either silent or one identical line per tick.
type failureRun struct {
	logf func(format string, args ...any)
	// failure renders the line for the first failure of a run.
	failure func(err error) string
	// recovery is printed when a run ends, with the number of attempts as its
	// only verb. An empty recovery keeps the end of a run quiet.
	recovery string
	reported bool
	attempts int
}

// failed records a failed attempt and reports it only when it starts a new run.
func (r *failureRun) failed(err error) {
	r.attempts++
	if r.reported {
		return
	}
	r.reported = true
	r.logf("%s", r.failure(err))
}

// recovered ends a run of failures, if one is open.
func (r *failureRun) recovered() {
	if !r.reported {
		return
	}
	if r.recovery != "" {
		r.logf(r.recovery, r.attempts)
	}
	r.reported = false
	r.attempts = 0
}

// getInteractions returns the interactions from the server.
func (c *Client) getInteractions(callback InteractionCallback) error {
	c.busy.RLock()
	defer c.busy.RUnlock()
	callback = c.withNotes(callback)

	builder := &strings.Builder{}
	builder.WriteString(c.serverURL.String())
	builder.WriteString("/poll?id=")
	builder.WriteString(c.correlationID)
	builder.WriteString("&secret=")
	builder.WriteString(c.secretKey)
	reqCtx, cancelReq := context.WithCancel(context.Background())
	defer cancelReq()
	req, err := retryablehttp.NewRequestWithContext(reqCtx, "GET", builder.String(), nil)
	if err != nil {
		return err
	}

	if c.token != "" {
		req.Header.Add("Authorization", c.token)
	}

	resp, err := c.httpClient.Do(req)
	defer func() { drainAndClose(resp, cancelReq) }()
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			return errAuth
		}
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			return errkit.Wrap(err, "could not read response body")
		}
		if stringsutil.ContainsAny(string(data), storage.ErrCorrelationIdNotFound.Error()) {
			return storage.ErrCorrelationIdNotFound
		}
		return fmt.Errorf("could not poll interactions: %s", string(data))
	}
	response := &types.PollResponse{}
	if err := json.NewDecoder(resp.Body).Decode(response); err != nil {
		// reported by the polling loop once per run of failures, not here on
		// every attempt
		return errkit.Wrap(err, "could not decode the poll response")
	}

	for _, data := range response.Data {
		plaintext, err := c.decryptMessage(response.AESKey, data)
		if err != nil {
			c.logger.Error().Msgf("Could not decrypt interaction: %v\n", err)
			continue
		}
		plaintext = bytes.TrimRight(plaintext, " \t\r\n")
		interaction := &types.Interaction{}
		if err := json.Unmarshal(plaintext, interaction); err != nil {
			c.logger.Error().Msgf("Could not unmarshal interaction data interaction: %v\n", err)
			continue
		}
		callback(interaction)
	}

	for _, plaintext := range response.Extra {
		interaction := &types.Interaction{}
		if err := json.Unmarshal([]byte(plaintext), interaction); err != nil {
			c.logger.Error().Msgf("Could not unmarshal interaction data interaction: %v\n", err)
			continue
		}
		callback(interaction)
	}

	// handle root-tld data if any
	for _, data := range response.TLDData {
		if len(data) == 0 {
			continue
		}
		interaction := &types.Interaction{}
		if err := json.Unmarshal([]byte(data), interaction); err != nil {
			c.logger.Error().Msgf("Could not unmarshal interaction data interaction: %v\n", err)
			continue
		}
		callback(interaction)
	}

	return nil
}

// TryGetAsnInfo attempts to enrich interaction with asn data
func (c *Client) TryGetAsnInfo(interaction *types.Interaction) error {
	var remoteIp string
	if iputil.IsIP(interaction.RemoteAddress) {
		remoteIp = interaction.RemoteAddress
	} else {
		var err error
		remoteIp, _, err = net.SplitHostPort(interaction.RemoteAddress)
		if err != nil {
			return err
		}
	}

	if asnItems, err := asnmap.DefaultClient.GetData(remoteIp); err == nil && len(asnItems) > 0 {
		for _, asnItem := range asnItems {
			// convert to map to prune and turn fields into camel case
			newOutputAsnItem := make(map[string]string)
			newOutputAsnItem["first-ip"] = asnItem.FirstIp
			newOutputAsnItem["last-ip"] = asnItem.LastIp
			newOutputAsnItem["asn"] = fmt.Sprintf("AS%d", asnItem.ASN)
			newOutputAsnItem["country"] = asnItem.Country
			newOutputAsnItem["org"] = asnItem.Org
			interaction.AsnInfo = append(interaction.AsnInfo, newOutputAsnItem)
		}
	}
	return nil
}

// StopPolling the interactsh server.
func (c *Client) StopPolling() error {
	c.busy.Lock()
	defer c.busy.Unlock()

	if c.State.Load() != Polling {
		return errors.New("client is not polling")
	}
	close(c.quitChan)

	c.State.Store(Idle)

	return nil
}

// Close closes the collaborator client and deregisters from the
// collaborator server if not explicitly asked by the user.
func (c *Client) Close() error {
	c.busy.Lock()
	defer c.busy.Unlock()

	if c.State.Load() == Polling {
		return errors.New("client should stop polling before closing")
	}
	if c.State.Load() == Closed {
		return errors.New("client is already closed")
	}

	// a failed deregister can be retried, so the channel is closed only once
	c.quitKeepAliveOnce.Do(func() { close(c.quitKeepAliveChan) })
	// a renewal that the server handles after the deregister request would
	// register the session again; one that timed out here may still do so
	c.keepAlive.Wait()

	register := types.DeregisterRequest{
		CorrelationID: c.correlationID,
		SecretKey:     c.secretKey,
	}
	data, err := json.Marshal(register)
	if err != nil {
		return errkit.Wrap(err, "could not marshal deregister request")
	}
	URL := c.serverURL.String() + "/deregister"
	reqCtx, cancelReq := context.WithCancel(context.Background())
	defer cancelReq()
	req, err := retryablehttp.NewRequestWithContext(reqCtx, "POST", URL, bytes.NewReader(data))
	if err != nil {
		return errkit.Wrap(err, "could not create new request")
	}
	req.ContentLength = int64(len(data))

	if c.token != "" {
		req.Header.Add("Authorization", c.token)
	}

	resp, err := c.httpClient.Do(req)
	defer func() { drainAndClose(resp, cancelReq) }()
	if err != nil {
		return errkit.Wrap(err, "could not make deregister request")
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("could not deregister to server: %s", string(data))
	}

	c.State.Store(Closed)

	return nil
}

// performRegistration registers the current client with the master server using the
// provided RSA Public Key as well as Correlation Key.
func (c *Client) performRegistration(serverURL string, payload []byte) error {
	_, err := c.register(serverURL, payload)
	return err
}

// register performs a registration attempt and reports whether it reached the
// server at all. A server that answers with an error still counts as reached:
// its answer is a verdict on the session, not a failure to reach it.
func (c *Client) register(serverURL string, payload []byte) (bool, error) {
	// By default we attempt registration once before switching to the next server
	ctx, cancelReq := context.WithCancel(context.WithValue(context.Background(), retryablehttp.RETRY_MAX, 0))
	defer cancelReq()

	URL := serverURL + "/register"
	req, err := retryablehttp.NewRequestWithContext(ctx, "POST", URL, bytes.NewReader(payload))
	if err != nil {
		return false, errkit.Wrap(err, "could not create new request")
	}
	req.ContentLength = int64(len(payload))

	if c.token != "" {
		req.Header.Add("Authorization", c.token)
	}

	resp, err := c.httpClient.Do(req)
	defer func() { drainAndClose(resp, cancelReq) }()
	if err != nil {
		return false, errkit.Wrap(err, "could not make register request")
	}
	if resp.StatusCode == http.StatusUnauthorized {
		// The request reached the server but the session was not renewed, so
		// this must not close a keep-alive failure run as if it had worked.
		return false, fmt.Errorf("%w: invalid token provided for interactsh server", errAuth)
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(resp.Body)
		// The one answer that means the session is alive: the server refusing a
		// registration because the id is already registered. Every other answer
		// means the renewal did not happen, so keep-alive must report it.
		if resp.StatusCode == http.StatusBadRequest && strings.Contains(string(data), duplicateRegistration) {
			return true, fmt.Errorf("could not register to server: %s", string(data))
		}
		return false, fmt.Errorf("could not register to server: %s", string(data))
	}
	response := &types.RegisterResponse{}
	if err := json.NewDecoder(resp.Body).Decode(response); err != nil {
		return false, errkit.Wrap(err, "could not decode the register response")
	}
	if response.Message == "" {
		return false, errors.New("could not get register response")
	}
	if response.Message != "registration successful" {
		return false, fmt.Errorf("could not get register response: %s", response.Message)
	}

	// A successful registration is authoritative about what the server offers,
	// including the absence of a capabilities block, which means the server
	// predates them.
	c.capabilitiesKnown.Store(true)
	if response.Capabilities != nil {
		c.capabilities.Store(response.Capabilities)
	}

	// only a client that has no state yet starts idle; a later re-registration
	// (keep-alive) must not undo Polling or Closed
	c.State.CompareAndSwap(nil, Idle)

	return true, nil
}

// CapabilitiesKnown reports whether a registration response has been received,
// which is what distinguishes a server that advertised no capabilities from a
// resumed session that never got to ask.
func (c *Client) CapabilitiesKnown() bool { return c.capabilitiesKnown.Load() }

// Capabilities returns the optional features advertised by the server at
// registration, or nil if the server did not advertise any.
func (c *Client) Capabilities() *types.Capabilities {
	caps, _ := c.capabilities.Load().(*types.Capabilities)
	return caps
}

// URL returns a new URL that can be used for external interaction requests.
func (c *Client) URL() string {
	if c.State.Load() == Closed {
		return ""
	}
	data := make([]byte, c.CorrelationIdNonceLength)
	_, _ = rand.Read(data)
	randomData := zbase32.StdEncoding.EncodeToString(data)
	if len(randomData) > c.CorrelationIdNonceLength {
		randomData = randomData[:c.CorrelationIdNonceLength]
	}

	builder := &strings.Builder{}
	builder.Grow(len(c.correlationID) + len(randomData) + len(c.serverURL.Host) + 1)
	builder.WriteString(c.correlationID)
	builder.WriteString(randomData)
	builder.WriteString(".")
	builder.WriteString(c.serverURL.Host)
	URL := builder.String()
	return URL
}

// SetNote attaches a note to a payload returned by URL. Interactions with that
// payload carry it in Interaction.Note, and SaveSessionTo keeps it, because a
// payload can be triggered days after it was generated.
func (c *Client) SetNote(payload, note string) {
	id, _, _ := strings.Cut(payload, ".")
	c.notesMu.Lock()
	defer c.notesMu.Unlock()
	if c.notes == nil {
		c.notes = make(map[string]string)
	}
	c.notes[id] = note
}

func (c *Client) withNotes(callback InteractionCallback) InteractionCallback {
	return func(interaction *types.Interaction) {
		c.notesMu.RLock()
		interaction.Note = c.notes[interaction.UniqueID]
		c.notesMu.RUnlock()
		callback(interaction)
	}
}

// decryptMessage decrypts an AES-256-RSA-OAEP encrypted message to string
func (c *Client) decryptMessage(key string, secureMessage string) ([]byte, error) {
	decodedKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return nil, err
	}

	// Decrypt the key plaintext first
	keyPlaintext, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, c.privKey, decodedKey, nil)
	if err != nil {
		return nil, err
	}

	cipherText, err := base64.StdEncoding.DecodeString(secureMessage)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(keyPlaintext)
	if err != nil {
		return nil, err
	}

	if len(cipherText) < aes.BlockSize {
		return nil, errors.New("ciphertext block size is too small")
	}

	// IV is at the start of the Ciphertext
	iv := cipherText[:aes.BlockSize]
	cipherText = cipherText[aes.BlockSize:]

	// XORKeyStream can work in-place if the two arguments are the same.
	stream := cipher.NewCTR(block, iv)
	decoded := make([]byte, len(cipherText))
	stream.XORKeyStream(decoded, cipherText)
	return decoded, nil
}

func (c *Client) SaveSessionTo(filename string) error {
	privateKeyData := x509.MarshalPKCS1PrivateKey(c.privKey)
	publicKeyData, err := encodePublicKey(c.pubKey)
	if err != nil {
		return err
	}
	sessionInfo := &options.SessionInfo{
		ServerURL:     c.serverURL.String(),
		Token:         c.token,
		PrivateKey:    string(privateKeyData),
		CorrelationID: c.correlationID,
		SecretKey:     c.secretKey,
		PublicKey:     publicKeyData,
	}
	c.notesMu.RLock()
	sessionInfo.Notes = maps.Clone(c.notes)
	c.notesMu.RUnlock()
	data, err := yaml.Marshal(sessionInfo)
	if err != nil {
		return err
	}
	return os.WriteFile(filename, data, 0o600)
}

// newAnonymousCorrelationID returns an xid-formatted correlation id that
// preserves the 4-byte timestamp prefix (for k-ordering and the server-side
// xidAlphabet validator) and replaces the remaining 8 bytes (machine, pid,
// counter) with crypto/rand. The result is still a valid xid string, still
// 20 chars from the [0-9a-v] alphabet, and still parseable with xid.FromString.
func newAnonymousCorrelationID() (string, error) {
	id := xid.NewWithTime(time.Now())
	// Overwrite machine (4..6), pid (7..8), counter (9..11) with random bytes.
	// id is xid.ID ([12]byte) and id[4:] aliases the same backing array.
	if _, err := rand.Read(id[4:]); err != nil {
		return "", err
	}
	return id.String(), nil
}

func drainAndClose(resp *http.Response, cancel context.CancelFunc) {
	if resp == nil || resp.Body == nil {
		return
	}
	stop := time.AfterFunc(verifyDrainTimeout, cancel)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	stop.Stop()
	_ = resp.Body.Close()
}
