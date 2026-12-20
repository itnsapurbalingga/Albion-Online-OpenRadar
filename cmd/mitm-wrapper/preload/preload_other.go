//go:build mitm_preload && !linux && !windows

package main

/*
#include <stdlib.h>
*/
import "C"

// Passive stub for platforms without an LD_PRELOAD injection path (e.g. macOS).
// The exports exist so tagged builds stay uniform, but they hook nothing: the
// interposer is Linux-only. Apply the environment anyway so the exported setters
// keep their documented behavior.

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
