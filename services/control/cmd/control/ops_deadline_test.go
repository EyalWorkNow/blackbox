package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The protected upload/download extend the server's short Read/WriteTimeout
// per request through http.ResponseController; behind ops.Count (the real
// handler chain) that must reach the connection, not fail with ErrNotSupported.
func TestDeadlineExtensionThroughOpsCount(t *testing.T) {
	ops := &Ops{}
	h := ops.Count(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if err := rc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil || n != 6 {
			http.Error(w, "short body", 500)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.Start()
	defer srv.Close()
	pr, pw := io.Pipe()
	go func() { // a slow client: the body takes longer than the server's ReadTimeout
		for range 3 {
			_, _ = pw.Write([]byte("ab"))
			time.Sleep(250 * time.Millisecond)
		}
		_ = pw.Close()
	}()
	res, err := http.Post(srv.URL, "application/octet-stream", pr)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("deadline extension through ops.Count: %d %s", res.StatusCode, b)
	}
}
