//go:build mitm_preload && windows

package main

/*
// Windows has no injection path for this build (passive per spec); the exports
// exist so the package stays c-shared-buildable, but they do not hook anything.
void preload_set_enabled(int v) { (void)v; }
void preload_set_game_port(int p) { (void)p; }
void preload_set_proxy(const char *v) { (void)v; }
*/
import "C"

//export go_mitm_init
func go_mitm_init() { applyEnv() }

//export go_mitm_set_enabled
func go_mitm_set_enabled(v C.int) { setEnabled(v != 0) }

//export go_mitm_set_proxy_addr
func go_mitm_set_proxy_addr(v *C.char) {
	if v != nil {
		setProxyAddr(C.GoString(v))
	}
}

//export go_mitm_set_game_port
func go_mitm_set_game_port(v C.int) { setGamePort(int(v)) }
