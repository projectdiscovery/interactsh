package server

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/types"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"golang.org/x/net/netutil"
)

const (
	// httpReadHeaderTimeout limits how long a client may take to send the
	// request headers. The TLS handshake has to finish within it too.
	httpReadHeaderTimeout = 10 * time.Second
	// httpReadTimeout limits how long reading a whole request may take.
	httpReadTimeout = time.Minute
	// httpWriteTimeout limits how long writing a response may take.
	httpWriteTimeout = time.Minute
	// httpIdleTimeout limits how long a keep-alive connection is kept idle.
	httpIdleTimeout = time.Minute
	// httpMaxHeaderBytes limits the size of the request line and headers. It
	// also bounds the header list of an HTTP/2 request.
	httpMaxHeaderBytes = 64 << 10
)

// HTTPServer is a http server instance that listens both
// TLS and Non-TLS based servers.
type HTTPServer struct {
	options         *Options
	tlsserver       http.Server
	nontlsserver    http.Server
	customBanner    string
	defaultResponse string
	staticHandler   http.Handler
}

type noopLogger struct {
}

func (l *noopLogger) Write(p []byte) (n int, err error) {
	return 0, nil
}

// disableDirectoryListing disables directory listing on http.FileServer
func disableDirectoryListing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") || r.URL.Path == "" {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NewHTTPServer returns a new TLS & Non-TLS HTTP server.
func NewHTTPServer(options *Options) (*HTTPServer, error) {
	server := &HTTPServer{options: options}

	// If a static directory is specified, also serve it.
	if options.HTTPDirectory != "" {
		abs, _ := filepath.Abs(options.HTTPDirectory)
		gologger.Info().Msgf("Loading directory (%s) to serve from : %s/s/", abs, strings.Join(options.Domains, ","))
		server.staticHandler = http.StripPrefix("/s/", disableDirectoryListing(http.FileServer(http.Dir(options.HTTPDirectory))))
	}
	// If custom index, read the custom index file and serve it.
	// Supports {DOMAIN} placeholders.
	if options.HTTPIndex != "" {
		abs, _ := filepath.Abs(options.HTTPIndex)
		gologger.Info().Msgf("Using custom server index: %s", abs)
		if data, err := os.ReadFile(options.HTTPIndex); err == nil {
			server.customBanner = string(data)
		}
	}
	// If default response file is specified, read it and serve for all requests.
	// This takes priority over all other response options.
	// Supports {DOMAIN} placeholders.
	if options.DefaultHTTPResponseFile != "" {
		abs, _ := filepath.Abs(options.DefaultHTTPResponseFile)
		gologger.Info().Msgf("Using default HTTP response file for all requests: %s", abs)
		if data, err := os.ReadFile(options.DefaultHTTPResponseFile); err == nil {
			server.defaultResponse = string(data)
		}
	}
	router := &http.ServeMux{}
	router.Handle("/", server.logger(server.corsMiddleware(http.HandlerFunc(server.defaultHandler))))
	router.Handle("/register", server.corsMiddleware(server.authMiddleware(http.HandlerFunc(server.registerHandler))))
	router.Handle("/deregister", server.corsMiddleware(server.authMiddleware(http.HandlerFunc(server.deregisterHandler))))
	router.Handle("/poll", server.corsMiddleware(server.authMiddleware(http.HandlerFunc(server.pollHandler))))
	// Registered even when uploads are disabled, so that an upload request to a
	// server without -upload gets a clean 501 rather than falling through to
	// "/", where the logger middleware would persist the whole file body as an
	// interaction record.
	//
	// Unlike the other authenticated routes this one is not wrapped in
	// authMiddleware: it checks the token itself, because a request that fails
	// the check has to be recorded as an interaction before the 401 and the
	// middleware returns too early to allow that. -upload forces -auth with a
	// random token, and the client refuses to send an upload to a server whose
	// advertised capabilities say uploads are off, so anything unauthenticated
	// arriving here is a target probing the endpoint -- exactly what we exist to
	// record.
	router.Handle("/upload", server.corsMiddleware(http.HandlerFunc(server.uploadHandler)))
	// Hosted files are served outside the logger middleware, which would
	// otherwise copy each file body into an interaction record; the handler
	// records a body-elided interaction itself. No CORS: these are fetched by
	// the target under test, not cross-origin by a browser.
	router.Handle("/f/", http.HandlerFunc(server.serveUploadedFile))
	if server.options.EnableMetrics {
		router.Handle("/metrics", server.corsMiddleware(server.authMiddleware(http.HandlerFunc(server.metricsHandler))))
	}
	server.tlsserver = http.Server{
		Addr:              formatAddress(options.ListenIP, options.HttpsPort),
		Handler:           router,
		ErrorLog:          log.New(&noopLogger{}, "", 0),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpMaxHeaderBytes,
	}
	server.nontlsserver = http.Server{
		Addr:              formatAddress(options.ListenIP, options.HttpPort),
		Handler:           router,
		ErrorLog:          log.New(&noopLogger{}, "", 0),
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    httpMaxHeaderBytes,
	}
	return server, nil
}

// ListenAndServe listens on http and/or https ports for the server.
func (h *HTTPServer) ListenAndServe(tlsConfig *tls.Config, httpAlive, httpsAlive chan bool) {
	go func() {
		if tlsConfig == nil {
			return
		}
		h.tlsserver.TLSConfig = tlsConfig

		httpsAlive <- true
		if err := h.listenAndServe(&h.tlsserver, true); err != nil {
			gologger.Error().Msgf("Could not serve http on tls: %s\n", err)
			httpsAlive <- false
		}
	}()

	httpAlive <- true
	if err := h.listenAndServe(&h.nontlsserver, false); err != nil {
		httpAlive <- false
		gologger.Error().Msgf("Could not serve http: %s\n", err)
	}
}

// listenAndServe is http.Server.ListenAndServe (or ListenAndServeTLS with the
// certificates of server.TLSConfig) on a listener that accepts at most
// MaxHTTPConnections connections at a time. Further connections wait in the
// kernel backlog until one is closed.
func (h *HTTPServer) listenAndServe(server *http.Server, useTLS bool) error {
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	listener = netutil.LimitListener(listener, h.options.GetMaxHTTPConnections())
	if useTLS {
		return server.ServeTLS(listener, "", "")
	}
	return server.Serve(listener)
}

func (h *HTTPServer) logger(handler http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Keep at most MaxBodySize bytes of the body. The dump is stored in
		// the interaction (and grows with JSON escaping), so an unbounded
		// body would let anyone exhaust the server memory.
		if r.Body != nil {
			r.Body = io.NopCloser(io.LimitReader(r.Body, h.options.GetMaxBodySize()))
		}
		req, _ := httputil.DumpRequest(r, true)
		reqString := string(req)

		gologger.Debug().Msgf("New HTTP request: \n\n%s\n", reqString)
		rec := &responseRecorder{ResponseRecorder: httptest.NewRecorder(), w: w, limit: h.options.GetMaxBodySize()}
		handler.ServeHTTP(rec, r)

		respString := rec.dump()

		if !rec.streaming {
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			data := rec.Body.Bytes()

			w.WriteHeader(rec.Result().StatusCode)
			_, _ = w.Write(data)
		}

		var host string
		// Check if the client's ip should be taken from a custom header (eg reverse proxy)
		if originIP := r.Header.Get(h.options.OriginIPHeader); originIP != "" {
			host = originIP
		} else {
			host, _, _ = net.SplitHostPort(r.RemoteAddr)
		}

		// if root-tld is enabled stores any interaction towards the main domain
		if h.options.RootTLD {
			for _, domain := range h.options.Domains {
				if h.options.RootTLD && hostWithinDomain(r.Host, domain) {
					ID := domain
					interaction := &Interaction{
						Protocol:      httpProtocol(r),
						UniqueID:      r.Host,
						FullId:        r.Host,
						RawRequest:    reqString,
						RawResponse:   respString,
						RemoteAddress: host,
						Timestamp:     time.Now(),
					}
					data, err := json.Marshal(interaction)
					if err != nil {
						gologger.Warning().Msgf("Could not encode root tld http interaction: %s\n", err)
					} else {
						gologger.Debug().Msgf("Root TLD HTTP Interaction: \n%s\n", string(data))
						if err := h.options.Storage.AddInteractionWithId(ID, data); err != nil {
							gologger.Warning().Msgf("Could not store root tld http interaction: %s\n", err)
						}
					}
				}
			}
		}

		matches := newRequestInteractions()
		if h.options.ScanEverywhere {
			chunks := stringsutil.SplitAny(reqString, ".\n\t\"'")
			for _, chunk := range chunks {
				for part, wholeToken := range matches.windows(chunk, h.options.GetIdLength()) {
					normalizedPart := strings.ToLower(part)
					if h.options.isCorrelationID(normalizedPart) && matches.accept(h.options, normalizedPart, wholeToken) {
						h.handleInteraction(r, normalizedPart, part, reqString, respString, host)
					}
				}
			}
		} else {
			requestHost := r.Host
			if hostOnly, _, err := net.SplitHostPort(r.Host); err == nil {
				requestHost = hostOnly
			}
			if len(strings.TrimSuffix(requestHost, ".")) > maxHostLength {
				return
			}
			parts := strings.Split(r.Host, ".")
			for i, part := range parts {
				for partChunk, wholeToken := range matches.windows(part, h.options.GetIdLength()) {
					normalizedPartChunk := strings.ToLower(partChunk)
					if h.options.isCorrelationID(normalizedPartChunk) && matches.accept(h.options, normalizedPartChunk, wholeToken) {
						fullID := part
						if i+1 <= len(parts) {
							fullID = strings.Join(parts[:i+1], ".")
						}
						h.handleInteraction(r, normalizedPartChunk, fullID, reqString, respString, host)
					}
				}
			}
		}
	}
}

// responseRecorder records a response for the interaction log. It buffers the
// response until the body grows past limit bytes; from then on it sends the
// headers and the buffered bytes to the client and streams the rest, so a
// large response (a file served from -http-directory) is not held in memory,
// and only its first limit bytes are kept in the record.
type responseRecorder struct {
	*httptest.ResponseRecorder
	w         http.ResponseWriter
	limit     int64
	streaming bool
}

func (r *responseRecorder) Write(p []byte) (int, error) {
	if r.streaming {
		return r.w.Write(p)
	}
	if int64(r.Body.Len()+len(p)) <= r.limit {
		return r.ResponseRecorder.Write(p)
	}
	keep := r.limit - int64(r.Body.Len())
	_, _ = r.ResponseRecorder.Write(p[:keep])
	r.streaming = true
	for k, v := range r.Header() {
		r.w.Header()[k] = v
	}
	r.w.WriteHeader(r.Code)
	if _, err := r.w.Write(r.Body.Bytes()); err != nil {
		return 0, err
	}
	if _, err := r.w.Write(p[keep:]); err != nil {
		return int(keep), err
	}
	return len(p), nil
}

// WriteString overrides the method promoted from the embedded
// httptest.ResponseRecorder, which would bypass the limit in Write.
func (r *responseRecorder) WriteString(s string) (int, error) {
	return r.Write([]byte(s))
}

// dump returns the response as the interaction records it. A streamed
// response keeps its headers and the first limit bytes of its body.
func (r *responseRecorder) dump() string {
	if !r.streaming {
		resp, _ := httputil.DumpResponse(r.Result(), true)
		return string(resp)
	}
	resp, _ := httputil.DumpResponse(r.Result(), false)
	return string(resp) + r.Body.String()
}

func httpProtocol(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func (h *HTTPServer) handleInteraction(r *http.Request, uniqueID, fullID, reqString, respString, hostPort string) {
	correlationID := uniqueID[:h.options.CorrelationIdLength]

	interaction := &Interaction{
		Protocol:      httpProtocol(r),
		UniqueID:      uniqueID,
		FullId:        fullID,
		RawRequest:    reqString,
		RawResponse:   respString,
		RemoteAddress: hostPort,
		Timestamp:     time.Now(),
	}
	data, err := json.Marshal(interaction)
	if err != nil {
		gologger.Warning().Msgf("Could not encode http interaction: %s\n", err)
	} else {
		gologger.Debug().Msgf("HTTP Interaction: \n%s\n", string(data))

		if err := h.options.Storage.AddInteraction(correlationID, data); err != nil {
			gologger.Warning().Msgf("Could not store http interaction: %s\n", err)
		}
	}
}

const banner = `<h1> Interactsh Server </h1>

<a href='https://github.com/projectdiscovery/interactsh'><b>Interactsh</b></a> is an open-source tool for detecting out-of-band interactions. It is a tool designed to detect vulnerabilities that cause external interactions.<br><br>

If you notice any interactions from <b>*.%s</b> in your logs, it's possible that someone (internal security engineers, pen-testers, bug-bounty hunters) has been testing your application.<br><br>

You should investigate the sites where these interactions were generated from, and if a vulnerability exists, examine the root cause and take the necessary steps to mitigate the issue.
`

func extractServerDomain(h *HTTPServer, req *http.Request) string {
	if h.options.HeaderServer != "" {
		return h.options.HeaderServer
	}

	var domain string
	// use first domain as default (todo: should be extracted from certificate)
	if len(h.options.Domains) > 0 {
		// attempts to extract the domain name from host header
		for _, configuredDomain := range h.options.Domains {
			if hostWithinDomain(req.Host, configuredDomain) {
				domain = configuredDomain
				break
			}
		}
		// fallback to first domain in case of unknown host header
		if domain == "" {
			domain = h.options.Domains[0]
		}
	}
	return domain
}

// defaultHandler is a handler for default collaborator requests
func (h *HTTPServer) defaultHandler(w http.ResponseWriter, req *http.Request) {
	atomic.AddUint64(&h.options.Stats.Http, 1)

	domain := extractServerDomain(h, req)
	w.Header().Set("Server", domain)
	if !h.options.NoVersionHeader {
		w.Header().Set("X-Interactsh-Version", h.options.Version)
	}

	reflection := h.options.URLReflection(req.Host)

	// If default response is set, serve it for all requests (highest priority)
	if h.defaultResponse != "" {
		_, _ = fmt.Fprint(w, strings.ReplaceAll(h.defaultResponse, "{DOMAIN}", domain))
		return
	}

	if stringsutil.HasPrefixI(req.URL.Path, "/s/") && h.staticHandler != nil {
		if h.options.DynamicResp && len(req.URL.Query()) > 0 {
			values := req.URL.Query()
			if headers := values["header"]; len(headers) > 0 {
				for _, header := range headers {
					if headerParts := strings.SplitN(header, ":", 2); len(headerParts) == 2 {
						w.Header().Add(headerParts[0], headerParts[1])
					}
				}
			}
			if delay := values.Get("delay"); delay != "" {
				if parsed, err := strconv.Atoi(delay); err == nil && !waitDelay(req, dynamicDelay(parsed)) {
					return
				}
			}
			if status := values.Get("status"); status != "" {
				writeStatusParam(w, status)
			}
		}
		h.staticHandler.ServeHTTP(w, req)
	} else if req.URL.Path == "/" && reflection == "" {
		if h.customBanner != "" {
			_, _ = fmt.Fprint(w, strings.ReplaceAll(h.customBanner, "{DOMAIN}", domain))
		} else {
			_, _ = fmt.Fprintf(w, banner, domain)
		}
	} else if strings.EqualFold(req.URL.Path, "/robots.txt") {
		_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: / # %s", reflection)
	} else if stringsutil.HasSuffixI(req.URL.Path, ".json") {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, "{\"data\":\"%s\"}", reflection)
	} else if stringsutil.HasSuffixI(req.URL.Path, ".xml") {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, "<data>%s</data>", reflection)
	} else {
		if h.options.DynamicResp && (len(req.URL.Query()) > 0 || stringsutil.HasPrefixI(req.URL.Path, "/b64_body:")) {
			writeResponseFromDynamicRequest(w, req)
			return
		}
		_, _ = fmt.Fprintf(w, "<html><head></head><body>%s</body></html>", reflection)
	}
}

// b64BodyPrefix marks a request path carrying a base64 encoded response body.
const b64BodyPrefix = "/b64_body:"

// decodeB64BodyPath decodes a /b64_body:<payload> path.
// HasPrefixI is case insensitive, so the payload offset is the prefix length
// rather than a second case-sensitive search. A single trailing slash is
// accepted as a terminator (nuclei templates use it); other slashes are left
// in place because they are valid in StdEncoding.
func decodeB64BodyPath(path string) []byte {
	if !stringsutil.HasPrefixI(path, b64BodyPrefix) {
		return nil
	}
	encoded := path[len(b64BodyPrefix):]
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err == nil {
		return decoded
	}
	if strings.HasSuffix(encoded, "/") {
		decoded, _ = base64.StdEncoding.DecodeString(strings.TrimSuffix(encoded, "/"))
		return decoded
	}
	return nil
}

// maxDynamicDelay caps the delay query parameter at half the write timeout,
// so a delayed response still fits in it. An uncapped sleep lets one request
// hold a connection slot until the server restarts. A variable so that tests
// can shorten it.
var maxDynamicDelay = httpWriteTimeout / 2

// dynamicDelay converts the delay query parameter (seconds) into a sleep of
// at most maxDynamicDelay.
func dynamicDelay(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	if int64(seconds) >= int64(maxDynamicDelay/time.Second) {
		return maxDynamicDelay
	}
	return time.Duration(seconds) * time.Second
}

// waitDelay waits for the given delay. It returns false when the client went
// away first, so the handler does not stay busy (and keep the connection) for
// the whole delay of a request nobody is waiting on.
func waitDelay(req *http.Request, delay time.Duration) bool {
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-req.Context().Done():
		return false
	}
}

// writeResponseFromDynamicRequest writes a response to http.ResponseWriter
// based on dynamic data from HTTP URL Query parameters.
//
// The following parameters are supported -
//
//	body (response body)
//	header (response header)
//	status (response status code)
//	delay (response time)
// writeStatusParam writes the status code requested with the status query
// parameter. Values that are not valid HTTP status codes are ignored, because
// net/http panics on WriteHeader codes outside 100-999.
func writeStatusParam(w http.ResponseWriter, status string) {
	if parsed, err := strconv.Atoi(status); err == nil && parsed >= 100 && parsed <= 999 {
		w.WriteHeader(parsed)
	}
}

func writeResponseFromDynamicRequest(w http.ResponseWriter, req *http.Request) {
	values := req.URL.Query()

	if headers := values["header"]; len(headers) > 0 {
		for _, header := range headers {
			if headerParts := strings.SplitN(header, ":", 2); len(headerParts) == 2 {
				w.Header().Add(headerParts[0], headerParts[1])
			}
		}
	}
	if delay := values.Get("delay"); delay != "" {
		parsed, _ := strconv.Atoi(delay)
		if !waitDelay(req, dynamicDelay(parsed)) {
			return
		}
	}
	if status := values.Get("status"); status != "" {
		writeStatusParam(w, status)
	}
	// The path body goes first, but only after the status and headers, because
	// the first write commits an implicit 200 and the headers set so far.
	if decoded := decodeB64BodyPath(req.URL.Path); decoded != nil {
		_, _ = w.Write(decoded)
	}
	if body := values.Get("body"); body != "" {
		_, _ = w.Write([]byte(body))
	}

	if b64_body := values.Get("b64_body"); b64_body != "" {
		decodedBytes, _ := base64.StdEncoding.DecodeString(string([]byte(b64_body)))
		_, _ = w.Write(decodedBytes)
	}
}

// maxControlBodySize bounds the JSON body of a register or deregister request.
// A request with an 8192-bit key is under 4 KiB.
const maxControlBodySize = 64 << 10

type RegisterRequest = types.RegisterRequest

// registerHandler is a handler for client register requests
func (h *HTTPServer) registerHandler(w http.ResponseWriter, req *http.Request) {
	r := &RegisterRequest{}
	req.Body = http.MaxBytesReader(w, req.Body, maxControlBodySize)
	if err := json.NewDecoder(req.Body).Decode(r); err != nil {
		gologger.Warning().Msgf("Could not decode json body: %s\n", err)
		jsonError(w, fmt.Sprintf("could not decode json body: %s", err), http.StatusBadRequest)
		return
	}

	if !h.options.isValidCorrelationID(r.CorrelationID) {
		jsonError(w, fmt.Sprintf("correlation-id must be %d lowercase characters from %q", h.options.CorrelationIdLength, xidAlphabet), http.StatusBadRequest)
		return
	}
	if r.SecretKey == "" {
		jsonError(w, "no secret specified for register", http.StatusBadRequest)
		return
	}

	if err := h.options.Storage.SetIDPublicKey(r.CorrelationID, r.SecretKey, r.PublicKey); err != nil {
		gologger.Warning().Msgf("Could not set id and public key for %s: %s\n", r.CorrelationID, err)
		jsonError(w, fmt.Sprintf("could not set id and public key: %s", err), http.StatusBadRequest)
		return
	}
	atomic.AddInt64(&h.options.Stats.Sessions, 1)
	atomic.AddInt64(&h.options.Stats.SessionsTotal, 1)

	// Capabilities ride along on the registration response so the client knows
	// whether uploads are available without a second round trip. Older clients
	// read only "message" and ignore the extra key.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(&RegisterResponse{
		Message:      "registration successful",
		Capabilities: h.capabilities(),
	})
	gologger.Debug().Msgf("Registered correlationID %s for key\n", r.CorrelationID)
}

type DeregisterRequest = types.DeregisterRequest

// deregisterHandler is a handler for client deregister requests
func (h *HTTPServer) deregisterHandler(w http.ResponseWriter, req *http.Request) {
	r := &DeregisterRequest{}
	req.Body = http.MaxBytesReader(w, req.Body, maxControlBodySize)
	if err := json.NewDecoder(req.Body).Decode(r); err != nil {
		gologger.Warning().Msgf("Could not decode json body: %s\n", err)
		jsonError(w, fmt.Sprintf("could not decode json body: %s", err), http.StatusBadRequest)
		return
	}

	if !h.options.isValidCorrelationID(r.CorrelationID) {
		gologger.Warning().Msgf("Could not deregister invalid correlation ID %s\n", r.CorrelationID)
		jsonError(w, fmt.Sprintf("invalid correlation-id: %s", r.CorrelationID), http.StatusBadRequest)
		return
	}
	if r.SecretKey == "" {
		gologger.Warning().Msgf("Could not deregister without secret key for %s\n", r.CorrelationID)
		jsonError(w, "no secret specified for deregister", http.StatusBadRequest)
		return
	}

	if err := h.options.Storage.RemoveID(r.CorrelationID, r.SecretKey); err != nil {
		gologger.Warning().Msgf("Could not remove id for %s: %s\n", r.CorrelationID, err)
		jsonError(w, fmt.Sprintf("could not remove id: %s", err), http.StatusBadRequest)
		return
	}

	// Deleted synchronously rather than queued: the cache eviction hook fired
	// by RemoveID above only enqueues the directory, leaving a window in which
	// a client that has just deregistered could still fetch its own hosted
	// files. Blocking here is safe -- unlike the cache's event goroutine, this
	// handler can afford the filesystem call -- and the deletion is idempotent,
	// so the queued removal that follows is a no-op.
	if h.options.UploadStore != nil {
		h.options.UploadStore.removeSessionNow(r.CorrelationID)
	}

	if h.options.RootTLD {
		for _, domain := range h.options.Domains {
			_ = h.options.Storage.RemoveConsumer(domain, r.CorrelationID)
		}
	}
	if h.options.Token != "" {
		_ = h.options.Storage.RemoveConsumer(h.options.Token, r.CorrelationID)
	}
	jsonMsg(w, "deregistration successful", http.StatusOK)
	gologger.Debug().Msgf("Deregistered correlationID %s for key\n", r.CorrelationID)
}

type PollResponse = types.PollResponse

// pollHandler is a handler for client poll requests
func (h *HTTPServer) pollHandler(w http.ResponseWriter, req *http.Request) {
	ID := req.URL.Query().Get("id")
	if ID == "" {
		jsonError(w, "no id specified for poll", http.StatusBadRequest)
		return
	}
	secret := req.URL.Query().Get("secret")
	if secret == "" {
		jsonError(w, "no secret specified for poll", http.StatusBadRequest)
		return
	}

	data, aesKey, err := h.options.Storage.GetInteractions(ID, secret)
	if err != nil {
		gologger.Warning().Msgf("Could not get interactions for %s: %s\n", ID, err)
		jsonError(w, fmt.Sprintf("could not get interactions: %s", err), http.StatusBadRequest)
		return
	}

	// At this point the client is authenticated, so we return also the data related to the auth token
	var tlddata, extradata []string
	if h.options.RootTLD {
		for _, domain := range h.options.Domains {
			interactions, _ := h.options.Storage.GetInteractionsWithIdForConsumer(domain, ID)
			// root domains interaction are not encrypted
			tlddata = append(tlddata, interactions...)
		}
	}
	if h.options.Token != "" {
		// auth token interactions are not encrypted
		extradata, _ = h.options.Storage.GetInteractionsWithIdForConsumer(h.options.Token, ID)
	}
	response := &PollResponse{Data: data, AESKey: aesKey, TLDData: tlddata, Extra: extradata}

	// Same pair jsonBody sets for every other JSON response. Without it net/http
	// sniffs the body as text/plain, and a client that keys off the header (or a
	// proxy that rewrites it) treats an interaction list as opaque text.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if err := json.NewEncoder(w).Encode(response); err != nil {
		gologger.Warning().Msgf("Could not encode interactions for %s: %s\n", ID, err)
		jsonError(w, fmt.Sprintf("could not encode interactions: %s", err), http.StatusBadRequest)
		return
	}
	gologger.Debug().Msgf("Polled %d interactions for %s correlationID\n", len(data), ID)
}

func (h *HTTPServer) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		allowOrigin := h.options.OriginURL
		// When the allowed origin is the wildcard, reflect the request's Origin
		// instead of returning "*". Browsers reject responses that combine
		// "Access-Control-Allow-Origin: *" with "Access-Control-Allow-Credentials: true",
		// so reflecting the origin keeps the default permissive while remaining valid.
		if h.options.OriginURL == "*" {
			if origin := req.Header.Get("Origin"); origin != "" {
				allowOrigin = origin
			}
			// Response varies by Origin, so caches must key on it.
			w.Header().Add("Vary", "Origin")
		}

		// Set CORS headers for the preflight request
		if req.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", allowOrigin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		next.ServeHTTP(w, req)
	})
}

func jsonBody(w http.ResponseWriter, key, value string, code int) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{key: value})
}

func jsonError(w http.ResponseWriter, err string, code int) {
	jsonBody(w, "error", err, code)
}

func jsonMsg(w http.ResponseWriter, err string, code int) {
	jsonBody(w, "message", err, code)
}

func (h *HTTPServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !h.checkToken(req) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, req)
	})
}

func (h *HTTPServer) checkToken(req *http.Request) bool {
	return !h.options.Auth || h.options.Auth && h.options.Token == req.Header.Get("Authorization")
}

// metricsHandler is a handler for /metrics endpoint
func (h *HTTPServer) metricsHandler(w http.ResponseWriter, req *http.Request) {
	interactMetrics := h.options.Stats.snapshot()
	interactMetrics.Cache = GetCacheMetrics(h.options)
	interactMetrics.Cpu = GetCpuMetrics()
	interactMetrics.Memory = GetMemoryMetrics()
	interactMetrics.Network = GetNetworkMetrics()

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(&interactMetrics)
}
