package cmd

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery"
	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery/applicationlayerdiscovery"
	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery/presentationlayerdiscovery"
	"github.com/kubescape/kubescape-network-scanner/pkg/networkscanner/servicediscovery/sessionlayerdiscovery"
)

type fakeSession struct{}

func (fakeSession) Protocol() servicediscovery.TransportProtocol { return servicediscovery.TCP }
func (fakeSession) SessionLayerDiscover(string, int) (servicediscovery.ISessionLayerDiscoveryResult, error) {
	return fakeSessionResult{}, nil
}

type fakeSessionResult struct{}

func (fakeSessionResult) Protocol() servicediscovery.SessionLayerProtocol {
	return servicediscovery.NO_SESSION_LAYER
}
func (fakeSessionResult) GetIsDetected() bool                   { return true }
func (fakeSessionResult) GetProperties() map[string]interface{} { return nil }
func (fakeSessionResult) GetSessionHandler() (servicediscovery.ISessionHandler, error) {
	return nil, nil
}

type fakePresentation struct{ detected bool }

func (f fakePresentation) Protocol() servicediscovery.PresentationLayerProtocol {
	return servicediscovery.HTTP
}
func (f fakePresentation) Discover(servicediscovery.ISessionHandler) (servicediscovery.IPresentationDiscoveryResult, error) {
	return fakePresentationResult(f), nil
}

type fakePresentationResult struct{ detected bool }

func (fakePresentationResult) Protocol() servicediscovery.PresentationLayerProtocol {
	return servicediscovery.HTTP
}
func (r fakePresentationResult) GetIsDetected() bool                 { return r.detected }
func (fakePresentationResult) GetProperties() map[string]interface{} { return nil }

// fakeApplication answers after delay. It is detected in its first detections calls.
type fakeApplication struct {
	delay      time.Duration
	detections int32
	calls      *atomic.Int32
}

func (fakeApplication) Protocol() string { return "fake" }
func (f fakeApplication) Discover(servicediscovery.ISessionHandler, servicediscovery.IPresentationDiscoveryResult) (servicediscovery.IApplicationDiscoveryResult, error) {
	call := f.calls.Add(1)
	time.Sleep(f.delay)
	return fakeApplicationResult{detected: call <= f.detections}, nil
}

type fakeApplicationResult struct{ detected bool }

func (fakeApplicationResult) Protocol() string                      { return "fake" }
func (r fakeApplicationResult) GetIsDetected() bool                 { return r.detected }
func (fakeApplicationResult) GetProperties() map[string]interface{} { return nil }
func (fakeApplicationResult) GetIsAuthRequired() bool               { return false }

// useFakes replaces the discovery lists: one application that is detected in its
// first detections calls, and three slower ones that are never detected.
func useFakes(t *testing.T, sessions int, http bool, detections int32) {
	t.Helper()
	sessionList := sessionlayerdiscovery.SessionDiscoveryList
	presentationList := presentationlayerdiscovery.PresentationDiscoveryList
	applicationList := applicationlayerdiscovery.ApplicationDiscoveryList
	t.Cleanup(func() {
		sessionlayerdiscovery.SessionDiscoveryList = sessionList
		presentationlayerdiscovery.PresentationDiscoveryList = presentationList
		applicationlayerdiscovery.ApplicationDiscoveryList = applicationList
	})

	tcp := string(servicediscovery.TCP)
	sessionlayerdiscovery.SessionDiscoveryList = nil
	for i := 0; i < sessions; i++ {
		sessionlayerdiscovery.SessionDiscoveryList = append(sessionlayerdiscovery.SessionDiscoveryList,
			sessionlayerdiscovery.SessionLayerDiscoveryListItem{Discovery: fakeSession{}, Reqirement: tcp})
	}
	presentationlayerdiscovery.PresentationDiscoveryList = []presentationlayerdiscovery.PresentationLayerDiscoveryListItem{
		{Discovery: fakePresentation{detected: http}, Reqirement: tcp},
	}
	applicationlayerdiscovery.ApplicationDiscoveryList = []applicationlayerdiscovery.ApplicationDiscoveryListItem{
		{Discovery: fakeApplication{detections: detections, calls: &atomic.Int32{}}, Reqirement: tcp},
	}
	for i := 0; i < 3; i++ {
		applicationlayerdiscovery.ApplicationDiscoveryList = append(applicationlayerdiscovery.ApplicationDiscoveryList,
			applicationlayerdiscovery.ApplicationDiscoveryListItem{Discovery: fakeApplication{delay: 20 * time.Millisecond, calls: &atomic.Int32{}}, Reqirement: tcp})
	}
}

func scanWithTimeout(t *testing.T) DiscoveryResult {
	t.Helper()
	done := make(chan DiscoveryResult, 1)
	go func() {
		result, _ := ScanTargets(context.Background(), "127.0.0.1", 1)
		done <- result
	}()
	select {
	case result := <-done:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("ScanTargets did not return")
		return DiscoveryResult{}
	}
}

// The scan stops at the first detected application. The other discoveries must
// still be able to finish.
func TestScanTargets_NoGoroutineLeak(t *testing.T) {
	for name, http := range map[string]bool{"http": true, "no presentation layer": false} {
		t.Run(name, func(t *testing.T) {
			useFakes(t, 1, http, 1000)
			before := runtime.NumGoroutine()

			const calls = 20
			for i := 0; i < calls; i++ {
				if result := scanWithTimeout(t); result.ApplicationLayer != "fake" {
					t.Fatalf("application layer = %q, want fake", result.ApplicationLayer)
				}
			}

			var after int
			for i := 0; i < 50; i++ {
				if after = runtime.NumGoroutine(); after <= before {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Errorf("%d goroutines before, %d after %d scans", before, after, calls)
		})
	}
}

// A TLS port is scanned twice, over TLS and over plain TCP. The second scan must
// end also when it detects nothing after the first one did.
func TestScanTargets_SecondSessionDetectsNothing(t *testing.T) {
	for name, http := range map[string]bool{"http": true, "no presentation layer": false} {
		t.Run(name, func(t *testing.T) {
			useFakes(t, 2, http, 1)
			if result := scanWithTimeout(t); result.ApplicationLayer != "fake" {
				t.Errorf("application layer = %q, want fake", result.ApplicationLayer)
			}
		})
	}
}
