// Package appcore is the shared application wiring used by both the desktop
// binary (cmd/radar, with TUI + libpcap capture) and the Android gomobile
// build (mobilecore, whose packets arrive from the native zdtun tunnel via
// JNI callbacks). It owns the logger, HTTP/
// WebSocket server, Photon parser and packet counters; how packets arrive
// (libpcap interfaces, PCAP-over-TCP receiver, or TUN) is decided by callers.
package appcore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	assets "github.com/nospy/albion-openradar"
	"github.com/nospy/albion-openradar/internal/capture"
	"github.com/nospy/albion-openradar/internal/logger"
	"github.com/nospy/albion-openradar/internal/mitm"
	"github.com/nospy/albion-openradar/internal/photon"
	"github.com/nospy/albion-openradar/internal/server"
)

const (
	DefaultPort       = 5001
	DefaultCaptureDir = "logs/captures"
	defaultMobilePCAP = ""
)

// Config configures an App. Zero values get desktop defaults.
type Config struct {
	// AppDir holds network.json and (by default) logs/captures.
	AppDir string
	// LoggerDir defaults to <AppDir>/logs (desktop passes "./logs").
	LoggerDir string
	// Port defaults to 5001.
	Port int
	// BindAddr, when set (e.g. "127.0.0.1:5001" on Android), overrides the
	// listen address. Empty binds ":<Port>" on all interfaces.
	BindAddr string
	// Version / BuildTime are reported by the HTTP server and banners.
	Version   string
	BuildTime string
	// DevMode reads web assets from DevAssetsDir (desktop -dev only).
	DevMode      bool
	DevAssetsDir string
	// ServerLogsEnabled seeds the file logger.
	ServerLogsEnabled bool
	// CaptureDir is where pcap recording writes (default <AppDir>/logs/captures).
	CaptureDir string
	// MobilePCAPAddr, when non-empty (e.g. ":5057"), starts the
	// PCAP-over-TCP receiver for PCAPdroid-style feeds.
	MobilePCAPAddr string
	// MITMEnable, when true, activates the Photon MITM proxy for live
	// player-position decryption. The proxy listens on MITMListenAddr and
	// forwards to MITMServerAddr. Disabled by default.
	MITMEnable bool
	// MITMListenAddr is the UDP address the MITM proxy binds to.
	MITMListenAddr string
	// MITMServerAddr is the real Albion game server UDP address.
	MITMServerAddr string
	// MITMLocalAddr is the local bind address for the proxy's upstream
	// connection to the game server.
	MITMLocalAddr string
	// MITMInPath routes captured packets through the MITM proxy (in-path
	// interception). When false the proxy, if any, stays idle and the normal
	// passive parser remains the event source, so an enabled toggle never
	// duplicates or hijacks passive capture. Defaults to false.
	MITMInPath bool
}

// mitmDefaultEnabled is injected at build time via
// -X .../internal/appcore.mitmDefaultEnabled=true|false. Source builds and
// `go test` default to OFF; `make MITM=on` builds pass "true".
var mitmDefaultEnabled = "false"

// defaultMITMEnabled reports the build-time MITM default. "true"/"1"
// (case-insensitive) enable it; anything else disables it.
func defaultMITMEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(mitmDefaultEnabled)) {
	case "true", "1":
		return true
	}
	return false
}

// MITMDHPrimeHex returns the Oakley 768-bit DH prime as a hex string.
func (cfg Config) MITMDHPrimeHex() string {
	return "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6D25A00D5683D342F7029B2ECFE4875657E7D25E3AD46E7DEC2AC802F6F2D81D9C7AC34A0169E95E4B5B9C5BD1C864CE4D59C57E8FB4D6CED38AEBEC1905AA961EF324CD6E5BF11C0A50EB8D0C6C3E5997A8DD0C6B97EF0D0F0B887082A9C7E6C8C3E1F2B7D5F4F0C1E91E72C2AF34A0C4E3C7E2E3C4A8C2E"
}

// App is the headless radar core: packets in, Photon events out to the
// WebSocket hub, HTTP serving the embedded web UI.
type App struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	cfg    Config

	logger         *logger.Logger
	httpServer     *server.HTTPServer
	wsHandler      *server.WebSocketHandler
	captureManager *capture.Manager
	recorder       *aggregateRecorder
	photonParser   *photon.PhotonParser
	mitmProxy      *mitm.Proxy
	mitmMu         sync.Mutex
	mitmEnabled    bool
	mitmInPath     bool
	mitmStarted    bool

	packetsProcessed atomic.Uint64
	packetsErrors    atomic.Uint64
	packetsEncrypted atomic.Uint64
	httpRunning      atomic.Bool

	mu       sync.Mutex
	started  bool
	shutdown bool
}

// New builds the app (without starting anything). parentCtx is derived
// internally; Shutdown cancels the derived context. manager may be nil, in
// which case one is created bound to the derived context.
func New(parentCtx context.Context, cfg Config, manager *capture.Manager, allIfaces []capture.NetworkInterface) (*App, error) {
	if cfg.AppDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("working directory: %w", err)
		}
		cfg.AppDir = wd
	}
	if cfg.LoggerDir == "" {
		cfg.LoggerDir = filepath.Join(cfg.AppDir, "logs")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.BuildTime == "" {
		cfg.BuildTime = "unknown"
	}
	if cfg.CaptureDir == "" {
		cfg.CaptureDir = filepath.Join(cfg.AppDir, DefaultCaptureDir)
	}
	if cfg.DevMode && cfg.DevAssetsDir == "" {
		cfg.DevAssetsDir = cfg.AppDir
	}

	ctx, cancel := context.WithCancel(parentCtx)
	if manager == nil {
		manager = capture.NewManager(ctx)
	}

	app := &App{
		ctx:            ctx,
		cancel:         cancel,
		cfg:            cfg,
		captureManager: manager,
	}
	app.recorder = newAggregateRecorder(manager)

	log := logger.New(cfg.LoggerDir, cfg.ServerLogsEnabled)
	app.logger = log
	wsHandler := server.NewWebSocketHandler(log)
	app.wsHandler = wsHandler

	httpServer, err := app.createHTTPServer(allIfaces, wsHandler, log)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create HTTP server: %w", err)
	}
	app.httpServer = httpServer

	app.photonParser = photon.NewPhotonParser(
		app.onPhotonEvent,
		app.onPhotonRequest,
		app.onPhotonResponse,
	)
	app.photonParser.OnEncrypted = app.onPhotonEncrypted
	app.photonParser.OnParseError = app.onPhotonParseError

	// Resolve the MITM toggle: explicit CLI enable wins, else a persisted
	// network.json value, else the build-time default (source builds OFF,
	// `make MITM=on` builds ON). Interception is only active when in-path
	// (MITMInPath) and a game server address is configured; otherwise the app
	// stays passively functional so a default-ON build never hijacks or
	// duplicates the passive capture path.
	persisted, perr := capture.ReadConfig(cfg.AppDir)
	if perr != nil {
		logger.PrintWarn("MITM", "could not read network.json for MITM default: %v", perr)
	}
	mitmEnabled := defaultMITMEnabled()
	if cfg.MITMEnable {
		mitmEnabled = true
	} else if persisted.MITMEnabled != nil {
		mitmEnabled = *persisted.MITMEnabled
	}
	app.mitmEnabled = mitmEnabled
	app.mitmInPath = cfg.MITMInPath

	if mitmEnabled && cfg.MITMInPath && cfg.MITMServerAddr != "" {
		proxyCfg := mitm.Config{
			Enabled:     true,
			ListenAddr:  cfg.MITMListenAddr,
			ServerAddr:  cfg.MITMServerAddr,
			LocalAddr:   cfg.MITMLocalAddr,
			DHPPrimeHex: cfg.MITMDHPrimeHex(),
			DHGenerator: 22,
		}
		proxy, err := mitm.NewProxy(
			proxyCfg,
			app.onPhotonEvent, // decrypted events go to the same pipeline
			app.onPhotonEncrypted,
			app.onPhotonError,
		)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("failed to create MITM proxy: %w", err)
		}
		app.mitmProxy = proxy
		logger.PrintInfo("MITM", "Photon MITM proxy initialized (in-path, listen=%s, server=%s)",
			cfg.MITMListenAddr, cfg.MITMServerAddr)
	} else if mitmEnabled {
		if cfg.MITMServerAddr == "" {
			logger.PrintWarn("MITM", "MITM enabled but no --mitm-server set; running passive (no interception)")
		} else {
			logger.PrintInfo("MITM", "MITM enabled (toggle ON); passive capture active, in-path interception not enabled (use --mitm-inpath)")
		}
	}

	manager.OnPacket(app.HandlePacket)
	return app, nil
}

// MITMEnabled reports the resolved MITM toggle (build default / persisted /
// CLI). It reflects intent; interception additionally requires in-path mode
// and a configured server address.
func (app *App) MITMEnabled() bool {
	app.mitmMu.Lock()
	defer app.mitmMu.Unlock()
	return app.mitmEnabled
}

// SetMITMEnabled updates the toggle, persists it to network.json (tri-state),
// and starts/stops the in-path proxy accordingly.
func (app *App) SetMITMEnabled(v bool) {
	app.mitmMu.Lock()
	app.mitmEnabled = v
	app.mitmMu.Unlock()
	if err := capture.MutateConfig(app.cfg.AppDir, func(c *capture.Config) {
		c.MITMEnabled = &v
	}); err != nil {
		logger.PrintWarn("MITM", "could not persist MITM enabled=%v: %v", v, err)
	}
	if v {
		app.startMITMInPath()
	} else {
		app.stopMITMProxy()
	}
}

func (app *App) startMITMInPath() {
	app.mitmMu.Lock()
	defer app.mitmMu.Unlock()
	if !app.mitmInPath {
		logger.PrintInfo("MITM", "MITM enabled but in-path interception not enabled; passive capture active")
		return
	}
	if app.mitmProxy != nil {
		if !app.mitmStarted {
			if err := app.mitmProxy.Start(); err != nil {
				logger.PrintError("MITM", "failed to start MITM proxy: %v", err)
				return
			}
			app.mitmStarted = true
		}
		return
	}
	if app.cfg.MITMServerAddr == "" {
		logger.PrintWarn("MITM", "MITM in-path enabled but no --mitm-server; passive (no interception)")
		return
	}
	proxy, err := mitm.NewProxy(mitm.Config{
		Enabled:     true,
		ListenAddr:  app.cfg.MITMListenAddr,
		ServerAddr:  app.cfg.MITMServerAddr,
		LocalAddr:   app.cfg.MITMLocalAddr,
		DHPPrimeHex: app.cfg.MITMDHPrimeHex(),
		DHGenerator: 22,
	}, app.onPhotonEvent, app.onPhotonEncrypted, app.onPhotonError)
	if err != nil {
		logger.PrintError("MITM", "failed to create MITM proxy: %v", err)
		return
	}
	if err := proxy.Start(); err != nil {
		logger.PrintError("MITM", "failed to start MITM proxy: %v", err)
		return
	}
	app.mitmProxy = proxy
	app.mitmStarted = true
}

func (app *App) stopMITMProxy() {
	app.mitmMu.Lock()
	defer app.mitmMu.Unlock()
	if app.mitmProxy != nil {
		if err := app.mitmProxy.Stop(); err != nil {
			logger.PrintError("MITM", "failed to stop MITM proxy: %v", err)
		}
		app.mitmProxy = nil
	}
	app.mitmStarted = false
}

func (app *App) createHTTPServer(allIfaces []capture.NetworkInterface, wsHandler *server.WebSocketHandler, log *logger.Logger) (*server.HTTPServer, error) {
	cfg := app.cfg
	var hs *server.HTTPServer
	var err error
	if cfg.DevMode {
		logger.PrintInfo("MODE", "Development mode: reading files from disk")
		hs, err = server.NewHTTPServerDev(cfg.Port, cfg.DevAssetsDir, wsHandler, log, cfg.Version, cfg.BuildTime, app.captureManager, allIfaces, app.recorder, cfg.CaptureDir)
	} else {
		logger.PrintInfo("MODE", "Production mode: using embedded assets")
		hs, err = server.NewHTTPServer(
			cfg.Port,
			assets.Images,
			assets.Scripts,
			assets.Data,
			assets.Sounds,
			assets.Styles,
			assets.Templates,
			wsHandler,
			log,
			cfg.Version,
			cfg.BuildTime,
			app.captureManager,
			allIfaces,
			cfg.AppDir,
			app.recorder,
			cfg.CaptureDir,
		)
	}
	if err != nil {
		return nil, err
	}
	if cfg.BindAddr != "" {
		hs.SetListenAddr(cfg.BindAddr)
	}
	return hs, nil
}

// --- accessors used by the desktop TUI and the mobile shell ---

func (app *App) Context() context.Context                   { return app.ctx }
func (app *App) Logger() *logger.Logger                     { return app.logger }
func (app *App) HTTPServer() *server.HTTPServer             { return app.httpServer }
func (app *App) WebSocketHandler() *server.WebSocketHandler { return app.wsHandler }
func (app *App) CaptureManager() *capture.Manager           { return app.captureManager }
func (app *App) Recorder() server.Recorder                  { return app.recorder }
func (app *App) Port() int                                  { return app.cfg.Port }
func (app *App) Version() string                            { return app.cfg.Version }
func (app *App) CaptureDir() string                         { return app.cfg.CaptureDir }

func (app *App) PacketsProcessed() uint64 { return app.packetsProcessed.Load() }
func (app *App) PacketsErrors() uint64    { return app.packetsErrors.Load() }
func (app *App) PacketsEncrypted() uint64 { return app.packetsEncrypted.Load() }
func (app *App) IsHTTPRunning() bool      { return app.httpRunning.Load() }

// --- lifecycle ---

// StartBackground starts the HTTP server (and the PCAP-over-TCP receiver
// when configured) on background goroutines.
func (app *App) StartBackground() error {
	app.mu.Lock()
	if app.started {
		app.mu.Unlock()
		return errors.New("appcore: already started")
	}
	app.started = true
	app.mu.Unlock()

	if app.cfg.MobilePCAPAddr != "" {
		if listener, err := net.Listen("tcp", app.cfg.MobilePCAPAddr); err != nil {
			logger.PrintWarn("NET", "Android PCAP receiver unavailable on %s: %v", app.cfg.MobilePCAPAddr, err)
		} else {
			logger.PrintSuccess("NET", "Android PCAP receiver: %s (TCP)", listener.Addr())
			app.wg.Go(func() {
				if err := capture.ServePCAP(app.ctx, listener, app.HandlePacket, func(err error) {
					logger.PrintWarn("PKT", "%v", err)
				}); err != nil && app.ctx.Err() == nil {
					logger.PrintError("PKT", "Android PCAP receiver stopped: %v", err)
				}
			})
		}
	}

	// Start the Photon MITM proxy when enabled. It binds to its own UDP
	// socket and feeds decrypted events into onPhotonEvent. Guarded so a
	// runtime toggle never double-starts it.
	if app.mitmProxy != nil {
		app.mitmMu.Lock()
		if !app.mitmStarted {
			if err := app.mitmProxy.Start(); err != nil {
				logger.PrintError("MITM", "Failed to start MITM proxy: %v", err)
			} else {
				app.mitmStarted = true
				logger.PrintSuccess("MITM", "Photon MITM proxy started")
			}
		}
		app.mitmMu.Unlock()
	}

	app.logger.PrintSessionInfo()
	logger.PrintInfo("APP", "Starting servers...")
	app.wg.Go(func() {
		app.httpRunning.Store(true)
		if err := app.httpServer.Start(); err != nil && !errors.Is(err, http.ErrServerClosed) && app.ctx.Err() == nil {
			logger.PrintError("HTTP", "Error: %v", err)
		}
		app.httpRunning.Store(false)
	})
	return nil
}

// Shutdown stops capture, HTTP and background goroutines. shutdownCtx
// bounds the graceful waits (http shutdown, manager close, goroutine join).
func (app *App) Shutdown(shutdownCtx context.Context) {
	app.mu.Lock()
	if app.shutdown {
		app.mu.Unlock()
		return
	}
	app.shutdown = true
	app.mu.Unlock()

	app.cancel()
	app.captureManager.Close(shutdownCtx)

	// Stop the MITM proxy if running.
	if app.mitmProxy != nil {
		if err := app.mitmProxy.Stop(); err != nil {
			logger.PrintError("MITM", "Failed to stop MITM proxy: %v", err)
		}
		app.mitmMu.Lock()
		app.mitmProxy = nil
		app.mitmStarted = false
		app.mitmMu.Unlock()
	}

	app.logger.Stop()

	if err := app.httpServer.Shutdown(shutdownCtx); err != nil {
		logger.PrintError("HTTP", "Shutdown error: %v", err)
	}

	done := make(chan struct{})
	go func() {
		app.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		logger.PrintSuccess("APP", "Shutdown complete")
	case <-shutdownCtx.Done():
		logger.PrintWarn("APP", "Shutdown timed out")
	}
}

// --- TUN (Android VPN, native zdtun) ---

// HandleRawPacket records one raw IP packet read from the TUN device by the
// native zdtun tunnel (no-op unless pcap recording is enabled). Albion UDP
// payloads observed by the tunnel arrive via HandlePacket instead.
func (app *App) HandleRawPacket(packet []byte) {
	app.recorder.recordRaw(packet)
}

// IsRecording reports whether pcap recording is currently enabled.
func (app *App) IsRecording() bool { return app.recorder.IsRecording() }

// --- packet pipeline (identical semantics to the original desktop App) ---

// HandlePacket feeds one UDP payload into the Photon parser.
//
// When the MITM proxy is running in-path (--mitm-inpath), the game client's
// traffic is routed to the proxy's own UDP socket and the proxy owns
// interception/relay. Feeding captured copies here would double-forward
// upstream traffic and duplicate events, so captured packets stay on the
// passive parser instead. Without in-path (the default, including default-ON
// builds started without --mitm-inpath) this remains the normal passive path
// and an enabled toggle never hijacks it.
func (app *App) HandlePacket(payload []byte) {
	if app.mitmProxy != nil && app.mitmInPath {
		// The proxy owns the in-path socket; do not ingest captured copies
		// into it (that would forward them a second time). Keep the passive
		// parser for counters/errors on the wire copy.
		if app.photonParser.ReceivePacket(payload) {
			app.packetsProcessed.Add(1)
		}
		return
	}
	if app.photonParser.ReceivePacket(payload) {
		app.packetsProcessed.Add(1)
	}
}

func (app *App) onPhotonParseError(reason string, payloadLen int) {
	n := app.packetsErrors.Add(1)
	if n%100 == 1 {
		logger.PrintWarn("PKT", "Parsing errors: %d (last reason: %s, payload len: %d)",
			n, reason, payloadLen)
	}
}

func (app *App) onPhotonEvent(event *photon.EventData) {
	photon.PostProcessEvent(event)
	realCode := event.Parameters[252]
	app.logger.Debug("EVENT_CAPTURE", fmt.Sprintf("Event_%v", realCode), map[string]any{
		"code":       realCode,
		"paramCount": len(event.Parameters),
	}, nil)
	app.wsHandler.BroadcastEvent(event)
}

func (app *App) onPhotonRequest(req *photon.OperationRequest) {
	photon.PostProcessRequest(req)
	app.wsHandler.BroadcastRequest(req)
}

func (app *App) onPhotonResponse(resp *photon.OperationResponse) {
	photon.PostProcessResponse(resp)
	app.wsHandler.BroadcastResponse(resp)
}

func (app *App) onPhotonEncrypted() {
	n := app.packetsEncrypted.Add(1)
	if n%100 == 1 {
		logger.PrintWarn("PKT", "Encrypted traffic seen (%d so far, ignored)", n)
	}
}

func (app *App) onPhotonError(err error) {
	logger.PrintWarn("MITM", "MITM proxy error: %v", err)
}
