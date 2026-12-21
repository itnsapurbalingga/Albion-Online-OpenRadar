# OpenRadar v2.4.2-dev

A development build that fixes the Photon MITM proxy dropping and re-establishing
the Albion game connection when tracking live player locations. It continues
`2.4.1-dev`, which already includes the MITM in-path toggle, the local player
position fix, and the MITM API endpoint tests.

---

## ⚠️ Before you upgrade

- **MITM stays enabled by default** in these builds (they are built with
  `MITM=on`). Passive capture mode remains available through the in-path toggle
  if you want the game connection fully stable.
- **This is a development build.** Validate the MITM path on your own client
  before relying on it for competitive play.

---

## 🎯 What you'll notice

- 🔌 **The MITM proxy no longer tears down the game connection.** It was
  creating two independent Diffie-Hellman key pairs, one per direction. The
  client and server therefore encrypted with mismatched shared secrets, the
  proxy couldn't decrypt either direction, and the game client reconnected in
  a loop — the "connection lost / packet flood" symptom. Both directions now
  share one DH key pair, so live positions decrypt and the connection stays up.
- 🧪 **Regression tests pin the fix.** `TestSessionsShareDHKeyAcrossDirections`
  (including the reverse direction order) and `TestCrossDirectionDecrypt`
  verify that both directions share the key pair and can decrypt the peer's
  traffic.

---

## 🛠️ Under the Hood

- **MITM key agreement** (`internal/mitm/proxy.go`): `getOrCreateSessionDir`
  now reuses the opposite Direction's DH key pair instead of generating an
  independent pair. Each Direction still derives its own decrypt/encrypt AES
  keys from the observed peer public keys, but the proxy's DH key is consistent,
  so the client and server derive matching shared secrets.
- **Prior disconnect fix retained:** the proxy re-encrypts the original
  decrypted event bytes rather than re-serializing the position-injected event,
  so the Albion client never sees unexpected `Parameters[4]/[5]`.

---

### Verification

```bash
sha256sum -c checksums-sha256.txt
```

### Requirements

**Windows:** Windows 10/11 (64-bit), [Npcap 1.87+](https://npcap.com/)
**Linux:** libpcap (`apt install libpcap0.8`), plus `libasound2` without PulseAudio or PipeWire

---

Reports and requests on the MITM connection-loss issue are welcome here and in
Discussions; contributors get credited in the published GitHub release notes.