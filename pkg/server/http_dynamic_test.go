package server

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

// The delay must end when the client goes away. A plain time.Sleep kept the
// handler goroutine (and the connection) busy for the whole delay, so a
// request like ?delay=100000 held a goroutine for more than a day per hit.
func TestWriteResponseFromDynamicRequestDelayStopsWhenClientDisconnects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "http://example.com/?delay=60", nil).WithContext(ctx)
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		writeResponseFromDynamicRequest(w, req)
		close(done)
	}()
	time.AfterFunc(50*time.Millisecond, cancel)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handler kept sleeping after the client disconnected")
	}
}
