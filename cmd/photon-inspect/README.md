# `cmd/photon-inspect` — passive Photon packet structure inspector

Read-only, passive UDP 5056 capture. Parses the outer Photon packet structure
(headers, commands, message types, event codes where visible) from your own
Albion Online traffic and emits one JSON line (or human-readable line) per
packet.

## Build & run

```bash
go build ./cmd/photon-inspect/          # -> photon-inspect binary
sudo setcap cap_net_raw=eip photon-inspect   # capture without root (Linux)
./photon-inspect -list                  # list interfaces
./photon-inspect -i wlan0               # capture on wlan0 (JSON)
./photon-inspect -i wlan0 -json         # machine-readable JSON lines
```

## What it reports

Per packet: timestamp, src/dst, packet/payload length, Photon flags, command
count, and per command: command type, channel, message type (request/response/event/encrypted),
and — only when the payload is not AES-wrapped — the event code and name
(e.g. `event=29(NewCharacter)`, `event=3(Move)`).

## What it does NOT do

**It cannot recover player positions.** Positions are protected by two
encryption layers:

1. **Photon AES-256-CBC** on all UDP 5056 traffic (key = SHA-256 of the
   Diffie-Hellman shared secret; IV = 16 null bytes).
2. **Albion XOR** with an 8-byte `XorCode` delivered via `KeySync` event 602,
   itself inside the AES wrapper.

Neither the AES key nor the `XorCode` ever appears decrypted on the wire, so a
passive listener sees only encrypted payloads for events 29/3. Decrypting them
requires a live Photon MITM that intercepts DH and rewrites the game's network
path — see `internal/mitm` and
`docs/technical/PLAYER_POSITIONS_MITM.md`. This tool does not build that
(inspect only).

Use this tool only to inspect your own local traffic. Capturing traffic you do
not own or may not monitor is prohibited.
