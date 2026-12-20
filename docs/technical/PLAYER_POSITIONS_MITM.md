# Player positions and the MITM proxy

OpenRadar ships a Photon MITM proxy (`internal/mitm`) that can decrypt other
players' live positions. It is disabled by default and must be opted into with
`--mitm --mitm-server <game-server>` (desktop) or the equivalent config in the
mobile shell. In passive mode the constraint below still applies.

*Last verified against code: 2026-12-20.*

## Problem

Players are detected on spawn (Event 29) along with their nickname, guild, alliance, equipment, and flag. Their **live positions** during play are XOR-encrypted on the wire and unreadable to a passive listener.

## Two layers of encryption

### Layer 1: Photon AES-256-CBC

All Photon traffic on UDP 5056 is AES-encrypted. Algorithm: AES-256-CBC. IV: 16 null bytes. Key: SHA256 of the Diffie-Hellman shared secret. DH prime: Oakley 768-bit. Generator: 22.

### Layer 2: Albion XOR

Player positions in events 29 and 3 carry an additional XOR layer with an 8-byte XorCode:

```
EncryptedPosition XOR XorCode = relative position
```

The XorCode is transmitted via `EventCodes.KeySync`, currently code 602, itself wrapped by Photon's AES layer. A passive pcap listener cannot read either of them without first cracking the AES wrapper. The code has moved with every upstream enum insertion, so read it from `EventCodes.js` rather than from the number in this page.

## Why a passive capture cannot recover positions

```
pcap capture
  -> AES-encrypted UDP traffic
    -> KeySync unreadable
      -> XorCode unknown
        -> positions stay encrypted
```

## What the DEATHEYE project did

DEATHEYE used Cryptonite, a custom Photon MITM proxy. The chain of operations was:

1. Stand a transparent UDP proxy between the client and the Albion server.
2. Intercept the Diffie-Hellman key exchange.
3. Derive the AES session key.
4. Decrypt the KeySync event to extract the 8-byte XorCode.
5. Decrypt the XOR-encrypted positions in events 29 and 3.

```csharp
float DecryptFloat(byte[] encrypted, byte[] xorCode) {
    byte[] decrypted = new byte[4];
    for (int i = 0; i < 4; i++) {
        decrypted[i] = (byte)(encrypted[i] ^ xorCode[i]);
    }
    return BitConverter.ToSingle(decrypted, 0);
}
```

Reference: DEATHEYE `Radar/Photon/PhotonParser.cs`, `Protocol/Connect/Messages/KeySyncEvent.cs`, with a Cryptonite dependency.

## Dead ends

### XOR with the packet header

Reading the first 8 bytes of the Photon header as a XOR pad does not recover positions. The XorCode is a dedicated value, not the header.

```javascript
const headerBytes = buffer.slice(1, 9);
const decrypted = coordBytes.map((b, i) => b ^ headerBytes[i]);
// produces garbage
```

### KeySync captured passively

Events arriving on the KeySync code from passive listening usually carry other unrelated content (journals and the like). The KeySync flavour is AES-wrapped and never appears decrypted on the wire. Confirmed in the radar's own pcap corpus.

## MITM implementation

OpenRadar now ships the MITM proxy at `internal/mitm`. It performs two
independent Oakley 768-bit Diffie-Hellman exchanges (client<->proxy and
proxy<->server), derives AES-256-CBC keys via SHA256 of the shared secrets,
decrypts the KeySync event (code 602) to extract the 8-byte XorCode, and
unlocks XOR-encrypted positions in events 3 (Move) and 29 (NewCharacter).
Decrypted events flow through the same WebSocket pipeline as passive events.

Enable it with:

```bash
radar --mitm --mitm-server <game-server-udp-addr>
```

The proxy listens on `--mitm-listen` (default `0.0.0.0:5056`) and must be
routed between the Albion client and the game server. Because this modifies
the game's network path, it increases detection risk and changes the threat
model — use it only in controlled environments. Passive mode (`--mitm` off)
remains the default and the recommended path for PvE play.

The XorCode is read from the KeySync event at runtime rather than hardcoded;
the code has moved with every upstream enum insertion (currently 602), so
`web/scripts/utils/EventCodes.js` remains the source of truth.

## Decision

OpenRadar offers both a passive capture path (the default, no MITM) and an
opt-in MITM proxy (`internal/mitm`) for live player positions. The passive
path follows the AlbionRadar model: detect spawns and identity without
modifying traffic. The MITM path is available for PvP and full-player-
tracking use cases where running a proxy is acceptable.

| Feature | DEATHEYE | OpenRadar passive | OpenRadar MITM |
|---|---|---|---|
| Player spawn / identity | yes | yes | yes |
| Player live position | yes | no (XOR-encrypted) | yes (decrypted via MITM) |
| Equipment ids | yes | yes | yes |
| Item power lookup | yes (XML) | yes (`itemsDatabase`) | yes (`itemsDatabase`) |

For the equipment side of the story, see `DEATHEYE_ANALYSIS.md`.

## References

- Photon MITM history: `DEATHEYE_ANALYSIS.md`.
- Discord (Jonyleeson, ex DEATHEYE dev): "The KeySync event itself is encrypted using photons built in encryption. Cryptonite decrypted any photon event/operation response that was encrypted." and "you won't be able to glean any information from listening on the wire, you need to set up a (custom photon) mitm proxy".
- Items database: `web/scripts/data/ItemsDatabase.js`, fed by `web/ao-bin-dumps/items.min.json`.
