# Linux MITM preload + wrapper

`libmitm_preload.so` is an `LD_PRELOAD` UDP interposer for the Albion client.
It redirects game traffic (UDP port 5056 by default) to the OpenRadar MITM
proxy and rewrites reply source addresses so the client still sees the real
game server. `mitm-wrapper.sh` launches a game/launcher with the preload
loaded; **MITM is enabled by default** (`MITM_ENABLED=1`), and
`MITM_ENABLED=0` opts out.

> **Threat model / limits:** this modifies the game's network path. Use it only
> in controlled environments where you are allowed to do so. The proxy is a
> transparent relay: without Diffie-Hellman payload rewriting the proxy does
> not yet possess the session keys, so wire decryption (and therefore decrypted
> live positions) is not delivered yet. See
> `docs/technical/PLAYER_POSITIONS_MITM.md`.

## Build

```bash
make build-preload
```

Outputs `libmitm_preload.so` in the repo root and `dist/`. Requires Linux with
cgo/gcc. The wrapper looks for the library in the repo root, `dist/`, or
`../../../libmitm_preload.so` (installed layout); override with
`MITM_PRELOAD=/path/to/libmitm_preload.so`.

## Run

1. Start the radar with the MITM proxy in-path and the real game server:

   ```bash
   ./OpenRadar-linux-amd64 --mitm-inpath --mitm-server <game-server-udp> \
       --mitm-listen 127.0.0.1:5056
   ```

   `--mitm-inpath` is required for the proxy to own the client path; without
   it the app stays fully passive even when the toggle is ON.

2. Run the game through the wrapper:

   ```bash
   ./cmd/mitm-wrapper/mitm-wrapper.sh <game-launcher> [args...]
   ```

   The wrapper defaults `MITM_ENABLED=1`, `MITM_PROXY_ADDR=127.0.0.1:5056`,
   and `MITM_GAME_PORT=5056`. Override `MITM_PROXY_ADDR` if the radar listens
   elsewhere.

To opt out for a run:

```bash
MITM_ENABLED=0 ./cmd/mitm-wrapper/mitm-wrapper.sh <game-launcher> [args...]
```

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `MITM_ENABLED` | `1` | `1`/`true` enables the interposer; `0`/`false` leaves traffic untouched |
| `MITM_PROXY_ADDR` | `127.0.0.1:5056` | radar MITM proxy listen address |
| `MITM_GAME_PORT` | `5056` | Albion game UDP port to intercept |
| `MITM_PRELOAD` | auto-detect | explicit path to `libmitm_preload.so` |

## Verification

The library exports `go_mitm_init`, `go_mitm_set_enabled`,
`go_mitm_set_proxy_addr`, and `go_mitm_set_game_port`; the constructor applies
`MITM_ENABLED` at load time. `nm -D libmitm_preload.so | grep go_mitm_init`
should show the exported symbols.

The interposer is exercised with UDP clients for `sendto`/`recvfrom`,
`connect`, and `sendmsg`/`recvmsg`: with `MITM_ENABLED=1` traffic reaches the
proxy and replies are sourced from the real game address; with `0`/unset it
goes direct.

## Windows / Android

Windows is passive (no injection path; the toggle can still be ON in builds).
Android uses the gomobile core and `network.json` tri-state, not this preload.