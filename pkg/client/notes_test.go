package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	fileutil "github.com/projectdiscovery/utils/file"
	"github.com/stretchr/testify/require"
)

// pollServesInteractionsOn answers polls with one plaintext interaction per id.
func pollServesInteractionsOn(t *testing.T, ids ...string) http.HandlerFunc {
	t.Helper()
	extra := make([]string, 0, len(ids))
	for _, id := range ids {
		data, err := json.Marshal(&types.Interaction{Protocol: "dns", UniqueID: id, FullId: id})
		require.NoError(t, err)
		extra = append(extra, string(data))
	}
	poll, err := json.Marshal(&types.PollResponse{Extra: extra})
	require.NoError(t, err)
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			_, _ = w.Write(poll)
		default:
			http.NotFound(w, r)
		}
	}
}

func payloadID(payload string) string {
	id, _, _ := strings.Cut(payload, ".")
	return id
}

func notesByID(t *testing.T, c *Client) map[string]string {
	t.Helper()
	notes := map[string]string{}
	require.NoError(t, c.getInteractions(func(i *types.Interaction) {
		notes[i.UniqueID] = i.Note
	}))
	return notes
}

func TestNoteFollowsInteractionsOnItsPayload(t *testing.T) {
	var noted, plain string
	c := newUploadClient(t, func(w http.ResponseWriter, r *http.Request) {
		pollServesInteractionsOn(t, payloadID(noted), payloadID(plain))(w, r)
	}, nil)
	noted, plain = c.URL(), c.URL()

	c.SetNote(noted, "log4j on the staging api")

	require.Equal(t, map[string]string{
		payloadID(noted): "log4j on the staging api",
		payloadID(plain): "",
	}, notesByID(t, c))
}

func TestNoteSurvivesSessionResume(t *testing.T) {
	var payload string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pollServesInteractionsOn(t, payloadID(payload))(w, r)
	}))
	t.Cleanup(ts.Close)
	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	original, err := New(&Options{ServerURL: ts.URL, DisableHTTPFallback: true, HTTPClient: httpClient})
	require.NoError(t, err)
	payload = original.URL()
	original.SetNote(payload, "blind xss in the support form")
	sessionFile := filepath.Join(t.TempDir(), "session.yaml")
	require.NoError(t, original.SaveSessionTo(sessionFile))

	// Loaded the way interactsh-client loads -sf.
	var sessionInfo *options.SessionInfo
	require.NoError(t, fileutil.Unmarshal(fileutil.YAML, []byte(sessionFile), &sessionInfo))
	resumed, err := New(&Options{SessionInfo: sessionInfo, HTTPClient: httpClient})
	require.NoError(t, err)

	require.Equal(t, map[string]string{payloadID(payload): "blind xss in the support form"}, notesByID(t, resumed))
}

func TestSetNoteIsSafeWhileSaving(t *testing.T) {
	c := newUploadClient(t, http.NotFound, nil)
	_, err := c.initializeRSAKeys()
	require.NoError(t, err)
	sessionFile := filepath.Join(t.TempDir(), "session.yaml")

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 100 {
			c.SetNote(c.URL(), fmt.Sprint(i))
		}
	}()
	for range 20 {
		require.NoError(t, c.SaveSessionTo(sessionFile))
	}
	<-done
}
