# Upstream integration in v0.3.0

Base: LitecoinZ Seeder v0.2.0, `be897a0d736a95eb55cfc3fe81213fcba86541c2`.
Reference: [sipa/bitcoin-seeder](https://github.com/sipa/bitcoin-seeder) at
`92d2b464702ac952cde59a29301dfcd9c1f81eb5` (2026-10-07).

The upstream changes were used as design references. This is a selective port,
not a wholesale cherry-pick or merge. Existing MIT license notices are retained.

| Upstream change | v0.3.0 adaptation |
| --- | --- |
| #130, `8e67bdb`, `c9b8eec` | Monotonic global deadlines, including fragmented SOCKS and bounded sends. |
| `5bc8bec` | LitecoinZ checkpoint header parser, default Core v3.0.4 mainnet/testnet checkpoints. |
| `058ff29`, `9b109c7` | Retain stricter LitecoinZ protocol and height requirements. |
| `0e3c33b`, `0a7417f`, `3bda9e0`, `91e021f` | Bounds before allocation, sanitized user agent, valid addr/inv framing and fRelay enforcement. |
| `0cd005e`, `699f9b3`, `9a5fdf4` | Explicit framing/checksum/handshake failure and exception-safe socket cleanup. |
| #127, `427782a`, `24b6c9e`, `d95c31f`, `e8582c0` | C++20 and modern wire codec. Keep legacy disk serialization separately for v0.2.0 compatibility rather than import incompatible Bitcoin layouts. |
| `a81a226`, `2cfc903`, `a39d791`, `1065303` | Portable build flags, valid varargs signature, bounded command copy, initialized legacy record count. |
| #129, `345b927`, `3d1f8e4`, `3366d78` | Optional unsigned zone export and a separate BIND publisher. No shell `--zone-reload` or seeder access to RNDC/keys. |

Retained from LitecoinZ v0.2.0: independent mainnet bootstrap, explicit testnet
seeds, fresh-peer expiry, no unverified fallback, periodic address rediscovery,
service-bit observations, independent state files, capped candidates, corrected
ignore logic, atomic database saves, restricted service account, UDP/TCP DNS,
EDNS(0), coherent multi-NS/SOA and the regression suite. Bitcoin magic, Bitcoin
checkpoint hashes, 80-byte header parsing, Bitcoin protocol minimum, BIP324 and
generic-network flags were not imported.

The historical record codec remains little-endian Linux LP64. The new wire
codec has explicit endianness and bounds. The known-header test is deliberately
narrow: it does not prove full chain state or current best work.
