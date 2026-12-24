package applicationlayerdiscovery

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestElasticsearchDiscovery_SilentServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}()
		}
	}()
	target := &fakeSessionHandler{host: "127.0.0.1", port: listener.Addr().(*net.TCPAddr).Port}

	done := make(chan error, 1)
	go func() {
		_, err := (&ElasticsearchDiscovery{}).Discover(target, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("expected an error from a server that never answers")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Discover did not return for a server that never answers")
	}
}

func TestElasticsearchDiscovery_Detected(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()
	target := &fakeSessionHandler{host: "127.0.0.1", port: server.Listener.Addr().(*net.TCPAddr).Port}

	result, err := (&ElasticsearchDiscovery{}).Discover(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.GetIsDetected() || result.GetIsAuthRequired() {
		t.Errorf("detected = %v, auth required = %v, want true and false", result.GetIsDetected(), result.GetIsAuthRequired())
	}
}
