package applicationlayerdiscovery

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
)

// startPostgres answers every startup message with a fatal error, as PostgreSQL
// does when it refuses a connection.
func startPostgres(t *testing.T, code, message string) *fakeSessionHandler {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	fields := "SFATAL\x00C" + code + "\x00M" + message + "\x00\x00"
	answer := binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(fields)+4))
	answer = append(answer, fields...)

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				size := make([]byte, 4)
				if _, err := io.ReadFull(conn, size); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(size))-4); err != nil {
					return
				}
				_, _ = conn.Write(answer)
			}()
		}
	}()
	return &fakeSessionHandler{host: "127.0.0.1", port: listener.Addr().(*net.TCPAddr).Port}
}

func TestPostgresDiscovery(t *testing.T) {
	tests := []struct {
		name         string
		code         string
		message      string
		detected     bool
		authRequired bool
	}{
		{
			name:         "no password and another superuser name",
			code:         "28000",
			message:      `role "postgres" does not exist`,
			detected:     true,
			authRequired: false,
		},
		{
			name:         "password required",
			code:         "28P01",
			message:      `password authentication failed for user "postgres"`,
			detected:     true,
			authRequired: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := (&PostgresDiscovery{}).Discover(startPostgres(t, tt.code, tt.message), nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.GetIsDetected() != tt.detected || result.GetIsAuthRequired() != tt.authRequired {
				t.Errorf("detected = %v, auth required = %v, want %v and %v",
					result.GetIsDetected(), result.GetIsAuthRequired(), tt.detected, tt.authRequired)
			}
		})
	}
}
