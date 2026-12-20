//go:build mitm_preload && linux

package main

/*
#cgo LDFLAGS: -lpthread -ldl
#include <stdlib.h>

void preload_set_enabled(int v);
void preload_set_game_port(int p);
void preload_set_proxy(const char *v);
*/
import "C"

import "unsafe"

// The library constructor (preload_core_linux.go) invokes go_mitm_init, which
// applies the environment and pushes it into the C interposer. The other
// exports allow explicit control (e.g. a launcher or test harness).

//export go_mitm_init
func go_mitm_init() {
	applyEnv()
	C.preload_set_enabled(boolToInt(isEnabled()))
	if p := currentProxyAddr(); p != "" {
		c := C.CString(p)
		C.preload_set_proxy(c)
		C.free(unsafe.Pointer(c))
	}
	C.preload_set_game_port(C.int(currentGamePort()))
}

//export go_mitm_set_enabled
func go_mitm_set_enabled(v C.int) {
	C.preload_set_enabled(v)
	setEnabled(v != 0)
}

//export go_mitm_set_proxy_addr
func go_mitm_set_proxy_addr(v *C.char) {
	if v == nil {
		return
	}
	C.preload_set_proxy(v)
	setProxyAddr(C.GoString(v))
}

//export go_mitm_set_game_port
func go_mitm_set_game_port(v C.int) {
	C.preload_set_game_port(v)
	setGamePort(int(v))
}

func boolToInt(v bool) C.int {
	if v {
		return 1
	}
	return 0
}
