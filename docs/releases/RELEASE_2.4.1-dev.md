# OpenRadar v2.4.1-dev

Real-time radar for Albion Online.

### 🐛 Bug Fixes

- fix OpenRadar lag (error connection of player_locations_mitm) ([1d771c7](https://github.com/itnsapurbalingga/Albion-Online-OpenRadar/commit/1d771c78d0d5c87973861851dda7ad42a5e926de))
- show players outside city on radar by fixing local player position tracking ([8e91518](https://github.com/itnsapurbalingga/Albion-Online-OpenRadar/commit/8e915182ef1644d7f6900cea60e26a3417b9d669))
- fix: share MITM DH key across directions to stop reconnect loop ([1c53153](https://github.com/itnsapurbalingga/Albion-Online-OpenRadar/commit/1c5315359098d928599672a28477f87a305e9a1a))

### ✨ Features

- add MITM in-path mode toggle for passive capture mode ([16a5142](https://github.com/itnsapurbalingga/Albion-Online-OpenRadar/commit/16a5142862689ce0c419780622d03a51ff0ca7cd))

### 🧪 Tests

- add MITM API endpoint tests ([588ddad](https://github.com/itnsapurbalingga/Albion-Online-OpenRadar/commit/588ddad479e62f3d23a10d729c43aac2f9f92968))
- add MITM DH key-sharing and cross-direction decryption tests ([1c53153](https://github.com/itnsapurbalingga/Albion-Online-OpenRadar/commit/1c5315359098d928599672a28477f87a305e9a1a))

---

### What this release does

This release adds a runtime toggle to switch the MITM proxy between **in-path mode** (default; intercepts traffic between game client and server for position decryption) and **passive capture mode** (reader-only; reads captured packets, decrypts player positions, and broadcasts via WebSocket `ws://host:5001/ws` without forwarding any packets to or from the game server, keeping the game connection stable).

This build also fixes local player position tracking so players outside the city are shown on the radar.

This update also fixes the Photon MITM proxy dropping and re-establishing the game connection for live player locations. The proxy was creating two independent Diffie-Hellman key pairs, one per direction. The client and server therefore encrypted with mismatched shared secrets, the proxy couldn't decrypt either direction, and the game client reconnected in a loop — the reported packet flooding and connection loss. Both directions now share one DH key pair, so live positions decrypt and the connection stays up. Regression tests cover both direction creation orders and cross-direction decryption.

The prior disconnect fix is retained: the proxy re-encrypts the original decrypted event bytes rather than re-serializing the position-injected event, so the Albion client never sees unexpected `Parameters[4]/[5]`.

The toggle is persisted in `network.json` and exposed through:
- Settings UI: **MITM In-Path Mode** (Settings > Debug > Network traffic, host-only)
- HTTP API: `GET /api/mitm/state` and `POST /api/mitm/inpath`

### Verification

```bash
sha256sum -c checksums-sha256.txt
```

### Requirements

**Windows:** Windows 10/11 (64-bit), [Npcap 1.87+](https://npcap.com/)

**Linux:** libpcap (`apt install libpcap0.8`), plus `libasound2` without PulseAudio or PipeWire