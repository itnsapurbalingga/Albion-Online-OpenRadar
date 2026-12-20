#!/usr/bin/env bash
# mitm-wrapper.sh — run an Albion client/launcher with the OpenRadar MITM preload.
#
# Default: MITM enabled (MITM_ENABLED=1). Set MITM_ENABLED=0 to opt out.
# The radar must be running with the MITM proxy in-path, e.g.:
#
#   radar --mitm-inpath --mitm-server <game-server-udp> --mitm-listen 127.0.0.1:5056
#
# then run the game through this wrapper:
#
#   ./mitm-wrapper.sh <game-launcher> [args...]
#
# Environment:
#   MITM_ENABLED       1/true (default) or 0/false to disable the interposer
#   MITM_PROXY_ADDR    radar MITM proxy listen address (default 127.0.0.1:5056)
#   MITM_GAME_PORT     Albion game UDP port to intercept (default 5056)
#   MITM_PRELOAD       explicit path to libmitm_preload.so
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

export MITM_ENABLED="${MITM_ENABLED:-1}"
export MITM_PROXY_ADDR="${MITM_PROXY_ADDR:-127.0.0.1:5056}"
export MITM_GAME_PORT="${MITM_GAME_PORT:-5056}"

find_preload() {
	local candidate
	for candidate in \
		"${MITM_PRELOAD:-}" \
		"$SCRIPT_DIR/../../libmitm_preload.so" \
		"$SCRIPT_DIR/../../dist/libmitm_preload.so" \
		"$SCRIPT_DIR/../../../libmitm_preload.so"; do
		if [[ -n "$candidate" && -f "$candidate" ]]; then
			printf '%s\n' "$candidate"
			return 0
		fi
	done
	return 1
}

if ! PRELOAD="$(find_preload)"; then
	printf 'mitm-wrapper: libmitm_preload.so not found (repo root, dist/, or ../../../).\n' >&2
	printf 'mitm-wrapper: run "make build-preload" or set MITM_PRELOAD=<path>.\n' >&2
	exit 1
fi

if [[ -z "${LD_PRELOAD:-}" ]]; then
	export LD_PRELOAD="$PRELOAD"
else
	export LD_PRELOAD="$LD_PRELOAD:$PRELOAD"
fi

if [[ $# -eq 0 ]]; then
	printf 'usage: %s <game-launcher> [args...]\n' "$0" >&2
	exit 2
fi

exec "$@"