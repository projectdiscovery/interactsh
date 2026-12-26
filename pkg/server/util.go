package server

import (
	"encoding/json"
	"errors"
	"iter"
	"net"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/interactsh/pkg/storage"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

// Correlation ids are produced from xid (cidl prefix) and zbase32 (cidn suffix),
// so detection is restricted to those alphabets to avoid false-positive matches
// inside ordinary domain labels (see issue #1362).
const (
	xidAlphabet     = "0123456789abcdefghijklmnopqrstuv"
	zbase32Alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"
)

var (
	xidAlphabetTable     = newAlphabetTable(xidAlphabet)
	zbase32AlphabetTable = newAlphabetTable(zbase32Alphabet)
	// idAlphabetTable holds the characters of either alphabet, the ones that
	// continue an id-sized window into a longer token.
	idAlphabetTable = newAlphabetTable(xidAlphabet + zbase32Alphabet)
)

func newAlphabetTable(alphabet string) [256]bool {
	var table [256]bool
	for i := 0; i < len(alphabet); i++ {
		c := alphabet[i]
		table[c] = true
		if c >= 'a' && c <= 'z' {
			table[c-32] = true
		}
	}
	return table
}

func inAlphabet(table [256]bool, s string) bool {
	for i := 0; i < len(s); i++ {
		if !table[s[i]] {
			return false
		}
	}
	return true
}

// isCorrelationIDPrefix checks the registered part of a callback identifier.
func (options *Options) isCorrelationIDPrefix(s string) bool {
	return len(s) == options.CorrelationIdLength && inAlphabet(xidAlphabetTable, s)
}

// isValidCorrelationID checks a correlation id sent by a client. Callback
// handlers lowercase DNS names before using them as storage keys, so an id
// with uppercase letters could never be correlated.
func (options *Options) isValidCorrelationID(s string) bool {
	return options.isCorrelationIDPrefix(s) && s == strings.ToLower(s)
}

func (options *Options) isCorrelationID(s string) bool {
	if len(s) != options.GetIdLength() {
		return false
	}
	if !options.isCorrelationIDPrefix(s[:options.CorrelationIdLength]) {
		return false
	}
	return inAlphabet(zbase32AlphabetTable, s[options.CorrelationIdLength:])
}

const (
	// maxRequestInteractions bounds the interactions one request can record,
	// since every match serializes the whole request.
	maxRequestInteractions = 16
	// maxRequestLookups bounds the correlation ids one request can look up in
	// the storage for windows inside a longer token, and again for whole
	// tokens, so a request makes at most twice this many lookups. A host name
	// has at most maxHostLength characters and so fewer id-sized windows than
	// this, whatever the id length, so a valid name is always scanned in full.
	maxRequestLookups = 256
	// maxHostLength is the longest host name in text form (RFC 1035 section
	// 2.3.4: 255 octets on the wire).
	maxHostLength = 253
)

// isRegisteredCorrelationID reports whether correlationID belongs to a
// registered session.
func (options *Options) isRegisteredCorrelationID(correlationID string) bool {
	if options.Storage == nil {
		return false
	}
	_, err := options.Storage.GetCacheItem(correlationID)
	if err != nil && !errors.Is(err, storage.ErrCorrelationIdNotFound) {
		gologger.Warning().Msgf("Could not look up correlation id %s: %s\n", correlationID, err)
	}
	return err == nil
}

// requestInteractions holds, for one request, the correlation ids already
// looked up and the unique ids already recorded. Lookups of whole tokens and
// of windows inside a longer token are counted apart, so that a long run of
// id-alphabet text such as hex or base64 cannot use up the lookups of an id
// written as a token of its own, as in "http://<id>.example.com".
type requestInteractions struct {
	registered    map[string]bool
	recorded      map[string]struct{}
	windowLookups int
	tokenLookups  int
}

func newRequestInteractions() *requestInteractions {
	return &requestInteractions{
		registered: make(map[string]bool),
		recorded:   make(map[string]struct{}),
	}
}

// accept reports whether an interaction should be recorded for uniqueID: the
// first time the request names it, if its correlation id is registered. The
// lookup comes before the interaction is built, so an id-shaped string that
// belongs to no session costs a lookup instead of an encode of the whole
// request, and each correlation id is looked up once per request. wholeToken
// tells which of the two lookup budgets a new lookup is charged to.
func (m *requestInteractions) accept(options *Options, uniqueID string, wholeToken bool) bool {
	if _, ok := m.recorded[uniqueID]; ok || len(m.recorded) >= maxRequestInteractions {
		return false
	}
	correlationID := uniqueID[:options.CorrelationIdLength]
	registered, ok := m.registered[correlationID]
	if !ok {
		if m.spent(wholeToken) {
			return false
		}
		if wholeToken {
			m.tokenLookups++
		} else {
			m.windowLookups++
		}
		registered = options.isRegisteredCorrelationID(correlationID)
		m.registered[correlationID] = registered
	}
	if !registered {
		return false
	}
	m.recorded[uniqueID] = struct{}{}
	return true
}

// spent reports whether the lookups for whole tokens, or for windows inside a
// longer token, are used up.
func (m *requestInteractions) spent(wholeToken bool) bool {
	if wholeToken {
		return m.tokenLookups >= maxRequestLookups
	}
	return m.windowLookups >= maxRequestLookups
}

// done reports whether the request has recorded maxRequestInteractions or
// used up both lookup budgets, after which nothing more is recorded.
func (m *requestInteractions) done() bool {
	return len(m.recorded) >= maxRequestInteractions || (m.spent(false) && m.spent(true))
}

// windows yields the substrings of s of length n, each with whether it is a
// whole token: no character of either id alphabet before or after it in s.
// A window is yielded while the lookups of its kind last, and the walk stops
// when the request is done. Unlike stringsutil.SlideWithLength it starts no
// goroutine, so the rest of a long input is not walked once nothing more can
// be recorded.
func (m *requestInteractions) windows(s string, n int) iter.Seq2[string, bool] {
	return func(yield func(string, bool) bool) {
		for i := 0; i+n <= len(s) && !m.done(); i++ {
			wholeToken := (i == 0 || !idAlphabetTable[s[i-1]]) && (i+n == len(s) || !idAlphabetTable[s[i+n]])
			if m.spent(wholeToken) {
				continue
			}
			if !yield(s[i:i+n], wholeToken) {
				return
			}
		}
	}
}

func formatAddress(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// storeInteraction marshals interaction and persists it under correlationID via Storage.AddInteraction.
// Each protocol handler builds its own protocol-specific Interaction and delegates the marshal/log/store
// step here so every match is stored independently (see issue #1362).
func (options *Options) storeInteraction(interaction *Interaction, correlationID string) {
	data, err := json.Marshal(interaction)
	if err != nil {
		gologger.Warning().Msgf("Could not encode %s interaction: %s\n", interaction.Protocol, err)
		return
	}
	gologger.Debug().Msgf("%s Interaction: \n%s\n", strings.ToUpper(interaction.Protocol), string(data))
	if options.Storage != nil {
		if err := options.Storage.AddInteraction(correlationID, data); err != nil {
			gologger.Warning().Msgf("Could not store %s interaction: %s\n", interaction.Protocol, err)
		}
	}
}

// storeRootTLDInteraction marshals interaction and persists it under id via Storage.AddInteractionWithId.
// Used when RootTLD is enabled and the request targets a configured parent domain directly.
func (options *Options) storeRootTLDInteraction(interaction *Interaction, id string) {
	data, err := json.Marshal(interaction)
	if err != nil {
		gologger.Warning().Msgf("Could not encode root tld %s interaction: %s\n", interaction.Protocol, err)
		return
	}
	gologger.Debug().Msgf("Root TLD %s Interaction: \n%s\n", strings.ToUpper(interaction.Protocol), string(data))
	if options.Storage != nil {
		if err := options.Storage.AddInteractionWithId(id, data); err != nil {
			gologger.Warning().Msgf("Could not store root tld %s interaction: %s\n", interaction.Protocol, err)
		}
	}
}

// extractCorrelationID finds the first correlation id embedded in a host,
// returning the full unique id (correlation id plus nonce) and the host label
// prefix it was found in.
//
// This mirrors the extraction the logger middleware performs, so that a request
// served from the file route is attributed to the same session the logger would
// have attributed it to. TestExtractCorrelationIDMatchesLogger keeps the two in
// step.
func (options *Options) extractCorrelationID(host string) (uniqueID, fullID string) {
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		host = hostOnly
	}
	// The windows are sliced directly rather than taken from
	// stringsutil.SlideWithLength: that helper feeds an unbuffered channel from
	// a goroutine, so returning on the first match would leave the goroutine,
	// and the whole host with it, blocked forever.
	n := options.GetIdLength()
	parts := strings.Split(host, ".")
	for i, part := range parts {
		for j := 0; j+n <= len(part); j++ {
			normalized := strings.ToLower(part[j : j+n])
			if !options.isCorrelationID(normalized) {
				continue
			}
			fullID := part
			if i+1 <= len(parts) {
				fullID = strings.Join(parts[:i+1], ".")
			}
			return normalized, fullID
		}
	}
	return "", ""
}

// hostWithinDomain reports whether host is domain itself or one of its
// subdomains. The match is on whole labels, so "notexample.com" is not within
// "example.com". A port and a trailing dot on host are ignored.
func hostWithinDomain(host, domain string) bool {
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		host = hostOnly
	}
	host = strings.TrimSuffix(host, ".")
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" {
		return false
	}
	return strings.EqualFold(host, domain) || stringsutil.HasSuffixI(host, "."+domain)
}
