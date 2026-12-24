package sessionlayerdiscovery

import (
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery"
)

type TlsSessionDiscovery struct {
}

type TlsSessionDiscoveryResult struct {
	isTls bool
	host  string
	port  int
}

type TlsSessionHandler struct {
	host string
	port int
	conn *tls.Conn
}

func (d *TlsSessionDiscovery) Protocol() servicediscovery.TransportProtocol {
	return servicediscovery.TCP
}

func (d *TlsSessionDiscovery) SessionLayerDiscover(hostAddr string, port int) (servicediscovery.ISessionLayerDiscoveryResult, error) {
	// Create a dialer with a timeout of 50 ms
	dialer := net.Dialer{
		Timeout: 180 * time.Millisecond,
	}

	// Create a TLS config with InsecureSkipVerify set
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
	}

	// Dial with the specified dialer and TLS config
	conn, err := tls.DialWithDialer(&dialer, "tcp", fmt.Sprintf("%s:%d", hostAddr, port), tlsConfig)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	return &TlsSessionDiscoveryResult{isTls: true, host: hostAddr, port: port}, nil
}

func (d *TlsSessionDiscoveryResult) Protocol() servicediscovery.SessionLayerProtocol {
	return servicediscovery.TLS
}

func (d *TlsSessionDiscoveryResult) GetIsDetected() bool {
	return d.isTls
}

func (d *TlsSessionDiscoveryResult) GetProperties() map[string]interface{} {
	return nil
}

func (d *TlsSessionDiscoveryResult) GetSessionHandler() (servicediscovery.ISessionHandler, error) {
	return &TlsSessionHandler{host: d.host, port: d.port}, nil
}

func (d *TlsSessionHandler) Connect() error {
	// Create a dialer with a timeout of 50 ms
	dialer := net.Dialer{
		Timeout: 180 * time.Millisecond,
	}

	// Create a TLS config with InsecureSkipVerify set
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true,
	}

	// Dial with the specified dialer and TLS config
	conn, err := tls.DialWithDialer(&dialer, "tcp", fmt.Sprintf("%s:%d", d.host, d.port), tlsConfig)
	if err != nil {
		return err
	}
	d.conn = conn
	return conn.SetDeadline(time.Now().Add(sessionTimeout))
}

func (d *TlsSessionHandler) Destory() error {
	return d.conn.Close()
}

func (d *TlsSessionHandler) Write(data []byte) (int, error) {
	return d.conn.Write(data)
}

func (d *TlsSessionHandler) Read(data []byte) (int, error) {
	return d.conn.Read(data)
}

func (d *TlsSessionHandler) GetHost() string {
	return d.host
}

func (d *TlsSessionHandler) GetPort() int {
	return d.port
}
