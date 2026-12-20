package appcore

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/nospy/albion-openradar/internal/capture"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestAppCoreMITMBuildDefaultAndPersistence(t *testing.T) {
	orig := mitmDefaultEnabled
	mitmDefaultEnabled = "true"
	t.Cleanup(func() { mitmDefaultEnabled = orig })

	newApp := func(t *testing.T, dir string, port int) *App {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		mgr := capture.NewManager(ctx)
		app, err := New(ctx, Config{
			AppDir:   dir,
			Port:     port,
			BindAddr: fmt.Sprintf("127.0.0.1:%d", port),
			Version:  "test",
		}, mgr, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := app.StartBackground(); err != nil {
			t.Fatalf("StartBackground: %v", err)
		}
		t.Cleanup(func() {
			cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer ccancel()
			app.Shutdown(cctx)
		})
		return app
	}

	dir := t.TempDir()
	// Build default ON -> toggle reports ON even with no in-path/server.
	app1 := newApp(t, dir, freePort(t))
	if !app1.MITMEnabled() {
		t.Fatalf("build default ON: MITMEnabled() = false, want true")
	}
	// Guard: default ON without --mitm-inpath must stay on the passive
	// parser for counters/events. The passive MITM proxy may also decrypt and
	// emit positions, but it never swallows packets or forwards them, so
	// garbage must still surface as a parse error.
	app1.HandlePacket([]byte{0xff, 0xff, 0xff}, false)
	if app1.PacketsErrors() == 0 {
		t.Fatal("default ON without in-path: passive parser not used (packets swallowed by MITM path)")
	}

	// Persisted disable survives a restart even in a default-ON build.
	app1.SetMITMEnabled(false)
	shutdownApp(t, app1)
	app2 := newApp(t, dir, freePort(t))
	if app2.MITMEnabled() {
		t.Fatalf("persisted false: MITMEnabled() = true, want false")
	}
}

func TestAppCorePassiveProxyExistsWithoutInPath(t *testing.T) {
	orig := mitmDefaultEnabled
	mitmDefaultEnabled = "true"
	t.Cleanup(func() { mitmDefaultEnabled = orig })

	dir := t.TempDir()
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	mgr := capture.NewManager(ctx)
	app, err := New(ctx, Config{
		AppDir:   dir,
		Port:     port,
		BindAddr: fmt.Sprintf("127.0.0.1:%d", port),
		Version:  "test",
	}, mgr, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := app.StartBackground(); err != nil {
		t.Fatalf("StartBackground: %v", err)
	}
	t.Cleanup(func() { shutdownApp(t, app) })

	// Default ON without in-path/server: a passive proxy must exist (so the
	// capture pipeline can decrypt positions) but must not bind a socket.
	if app.mitmProxy == nil {
		t.Fatal("default ON passive build: MITM proxy not created")
	}
	if app.mitmStarted {
		t.Fatal("passive proxy started a socket; want passive-only")
	}

	// Toggling off must stop/drop the passive proxy.
	app.SetMITMEnabled(false)
	if app.mitmProxy != nil {
		t.Fatal("SetMITMEnabled(false): proxy still present")
	}
}

func shutdownApp(t *testing.T, app *App) {
	t.Helper()
	cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer ccancel()
	app.Shutdown(cctx)
}

func TestAppCoreServesHTTPAndCountsPackets(t *testing.T) {
	dir := t.TempDir()
	port := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	mgr := capture.NewManager(ctx)
	app, err := New(ctx, Config{
		AppDir:   dir,
		Port:     port,
		BindAddr: fmt.Sprintf("127.0.0.1:%d", port),
		Version:  "test",
	}, mgr, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := app.StartBackground(); err != nil {
		t.Fatalf("StartBackground: %v", err)
	}
	defer func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer ccancel()
		app.Shutdown(cctx)
	}()

	url := fmt.Sprintf("http://127.0.0.1:%d/api/network/state", port)
	deadline := time.Now().Add(5 * time.Second)
	var resp *http.Response
	for time.Now().Before(deadline) {
		resp, err = http.Get(url) //nolint:gosec // test loopback
		if err == nil && resp.StatusCode == http.StatusOK {
			break
		}
		if resp != nil {
			resp.Body.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("state endpoint not serving: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// Garbage payload must be counted as a parse error, not processed.
	app.HandlePacket([]byte{0xff, 0xff, 0xff}, false)
	if app.PacketsErrors() == 0 {
		t.Fatal("expected parse error counter to increment for garbage payload")
	}
	if !app.IsHTTPRunning() {
		t.Fatal("expected HTTP running after StartBackground")
	}
}
