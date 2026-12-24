package presentationlayerdiscovery

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery"
	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery/sessionlayerdiscovery"
)

// silentServer accepts connections, reads everything and never answers, like a
// syslog or a Fluentd input.
func silentServer(t *testing.T, tlsConfig *tls.Config) (string, int) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if tlsConfig != nil {
		listener = tls.NewListener(listener, tlsConfig)
	}
	t.Cleanup(func() { listener.Close() })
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
	addr := listener.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func sessionHandler(t *testing.T, discovery servicediscovery.SessionLayerProtocolDiscovery, host string, port int) servicediscovery.ISessionHandler {
	t.Helper()
	session, err := discovery.SessionLayerDiscover(host, port)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := session.GetSessionHandler()
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestHttpDiscovery_SilentServer(t *testing.T) {
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer certServer.Close()

	tests := []struct {
		name      string
		discovery servicediscovery.SessionLayerProtocolDiscovery
		tlsConfig *tls.Config
	}{
		{name: "tcp", discovery: &sessionlayerdiscovery.TcpSessionDiscovery{}},
		{name: "tls", discovery: &sessionlayerdiscovery.TlsSessionDiscovery{}, tlsConfig: &tls.Config{Certificates: certServer.TLS.Certificates}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, port := silentServer(t, tt.tlsConfig)
			handler := sessionHandler(t, tt.discovery, host, port)

			done := make(chan error, 1)
			go func() {
				_, err := (&HttpDiscovery{}).Discover(handler)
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
		})
	}
}

func TestHttpDiscovery_HttpServer(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr)
	handler := sessionHandler(t, &sessionlayerdiscovery.TcpSessionDiscovery{}, addr.IP.String(), addr.Port)

	result, err := (&HttpDiscovery{}).Discover(handler)
	if err != nil {
		t.Fatal(err)
	}
	if !result.GetIsDetected() {
		t.Error("an HTTP server was not detected")
	}
}
