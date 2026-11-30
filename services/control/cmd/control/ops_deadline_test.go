package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// The protected upload/download extend the server's short Read/WriteTimeout
// for the whole transfer (pool.ExtendTransferDeadlines, the helper the upload
// spool and the download use). Behind ops.Count (the real handler chain), over
// TLS with HTTP/1.1 and HTTP/2, a body slower than both server timeouts must be
// read AND the response written afterwards.
func TestDeadlineExtensionThroughOpsCount(t *testing.T) {
	ops := &Ops{}
	h := ops.Count(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := pool.ExtendTransferDeadlines(w, 10*time.Second); err != nil {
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
	srv.EnableHTTP2 = true
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.StartTLS()
	defer srv.Close()
	h1 := srv.Client().Transport.(*http.Transport).Clone()
	h1.ForceAttemptHTTP2 = false
	h1.TLSClientConfig.NextProtos = []string{"http/1.1"}
	h1.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	for name, c := range map[string]*http.Client{"HTTP/1.1": {Transport: h1}, "HTTP/2": srv.Client()} {
		pr, pw := io.Pipe()
		go func() { // a slow client: the body takes longer than both server timeouts
			for range 3 {
				_, _ = pw.Write([]byte("ab"))
				time.Sleep(250 * time.Millisecond)
			}
			_ = pw.Close()
		}()
		res, err := c.Post(srv.URL, "application/octet-stream", pr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || string(b) != "ok" {
			t.Fatalf("%s: %d %q %v", name, res.StatusCode, b, err)
		}
		if want := map[string]int{"HTTP/1.1": 1, "HTTP/2": 2}[name]; res.ProtoMajor != want {
			t.Fatalf("%s: negotiated %s", name, res.Proto)
		}
	}
}
