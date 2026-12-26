package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/client"
	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	fileutil "github.com/projectdiscovery/utils/file"
	"github.com/stretchr/testify/require"
)

func TestNoteFollowsHostedFileURLs(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_ = json.NewEncoder(w).Encode(&types.RegisterResponse{Message: "registration successful", Capabilities: &types.Capabilities{Upload: true}})
		case "/upload":
			_ = json.NewEncoder(w).Encode(&types.UploadResponse{Files: []types.UploadedFileResponse{{Name: "x.dtd", HTTPPath: "/f/x.dtd"}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	c, err := client.New(&client.Options{ServerURL: ts.URL, DisableHTTPFallback: true, HTTPClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)})
	require.NoError(t, err)

	file := filepath.Join(t.TempDir(), "x.dtd")
	require.NoError(t, writeLines(file, []string{"payload"}))
	urls := uploadFiles(c, &options.CLIClientOptions{Files: []string{file}, Note: "xxe in the importer"})
	require.Len(t, urls, 1)

	sessionFile := filepath.Join(t.TempDir(), "session.yaml")
	require.NoError(t, c.SaveSessionTo(sessionFile))
	var sessionInfo *options.SessionInfo
	require.NoError(t, fileutil.Unmarshal(fileutil.YAML, []byte(sessionFile), &sessionInfo))
	u, err := url.Parse(urls[0])
	require.NoError(t, err)
	id, _, _ := strings.Cut(u.Host, ".")
	require.Equal(t, "xxe in the importer", sessionInfo.Notes[id])
}
