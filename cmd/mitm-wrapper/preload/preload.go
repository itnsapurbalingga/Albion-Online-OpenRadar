package main

// libmitm_preload — LD_PRELOAD UDP interposer for the Albion client.
//
// Build (Linux/cgo):
//
//	go build -tags=mitm_preload -buildmode=c-shared -o libmitm_preload.so ./cmd/mitm-wrapper/preload
//
// The shared library is loaded into the Albion client with LD_PRELOAD. Its
// interposer (preload_linux.go) redirects game traffic — UDP port 5056 by
// default — to the OpenRadar MITM proxy (MITM_PROXY_ADDR), rewriting replies
// so the client still sees the real game server as the source. This file holds
// the pure-Go environment parsing and state; the cgo exports/interposer are
// build-tagged files.
//
// Environment:
//
//	MITM_ENABLED=1|true   enable the interposer (wrapper defaults to 1)
//	MITM_ENABLED=0|false  opt out; traffic flows untouched
//	MITM_PROXY_ADDR       radar MITM proxy listen address (default 127.0.0.1:5056)
//	MITM_GAME_PORT        Albion game UDP port to intercept (default 5056)

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	defaultProxyAddr = "127.0.0.1:5056"
	defaultGamePort  = 5056
)

var (
	mitmEnabled atomic.Bool
	mitmProxy   atomic.Value // string
	mitmPort    atomic.Int32
)

func init() {
	mitmProxy.Store(defaultProxyAddr)
	mitmPort.Store(defaultGamePort)
}

// configFromEnv reads the wrapper's environment. MITM_ENABLED=1/true enables
// the interposer; MITM_PROXY_ADDR is the radar proxy's listen address;
// MITM_GAME_PORT is the Albion game UDP port to intercept (default 5056).
func configFromEnv() (enabled bool, proxy string, gamePort int) {
	v := strings.TrimSpace(os.Getenv("MITM_ENABLED"))
	enabled = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")

	proxy = strings.TrimSpace(os.Getenv("MITM_PROXY_ADDR"))
	if proxy == "" {
		proxy = defaultProxyAddr
	}

	gamePort = defaultGamePort
	if p := strings.TrimSpace(os.Getenv("MITM_GAME_PORT")); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			gamePort = n
		}
	}
	return enabled, proxy, gamePort
}

func applyEnv() {
	enabled, proxy, gamePort := configFromEnv()
	mitmEnabled.Store(enabled)
	mitmProxy.Store(proxy)
	mitmPort.Store(int32(gamePort))
}

func isEnabled() bool { return mitmEnabled.Load() }

func currentProxyAddr() string {
	if v := mitmProxy.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return defaultProxyAddr
}

func currentGamePort() int {
	if p := mitmPort.Load(); p > 0 {
		return int(p)
	}
	return defaultGamePort
}

func setEnabled(v bool) { mitmEnabled.Store(v) }
func setProxyAddr(v string) {
	if v != "" {
		mitmProxy.Store(v)
	}
}
func setGamePort(v int) {
	if v > 0 {
		mitmPort.Store(int32(v))
	}
}

// goMitmInit applies the environment. Explicit callers/tests use this directly
// (the cgo export go_mitm_init does the same and pushes values to the C
// interposer).
func goMitmInit() { applyEnv() }

// main is required for plain (non c-shared) builds of this package; the
// c-shared build does not invoke it.
func main() {}
