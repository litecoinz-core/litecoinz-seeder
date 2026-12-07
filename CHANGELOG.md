# Changelog

Notable changes to LitecoinZ Seeder are recorded in this file.
Application releases use `MAJOR.MINOR.PATCH` version numbers independently
of the P2P protocol and on-disk database versions.

## [0.3.0] - 2026-12-07

### Added

- Mandatory LitecoinZ-specific known-block verification via `getheaders` / `headers`,
  default mainnet and testnet checkpoints from Core v3.0.4, and `--knownblock`.
- C++20 bounded wire codec, explicit little-endian integers and canonical CompactSize.
  Supports 140-byte Equihash header prefixes plus 100- or 1344-byte solutions.
- Monotonic handshake (30s) and connection (60s) deadlines, including TCP and
  proxy negotiation; exact partial SOCKS reads and bounded nonblocking sends.
- Payload (256 KiB), user agent (256 bytes), address (1,000) and inventory (5,000)
  limits; sanitized peer identification, rejected invalid checkpoint responses
  and unsolicited transaction inventory. Random local handshake nonce.
- Optional crawler-only mode (`--nodns`) and atomic unsigned zone snapshots
  (`--zonefile`, `--zone-interval`), with persistent serial and empty-set withdrawal.
- Optional, separately privileged BIND9 zone handoff, documentation and systemd
  examples. The crawler has no DNSSEC keys or arbitrary reload command.
- Regression fixtures from real LitecoinZ genesis headers and v0.2.0 disk data,
  20,000 header mutations, existing 20,000 DNS mutations, negative P2P cases,
  SOCKS fragmentation/deadline tests, and zone export/publisher tests.
- GitHub Actions for GCC, Clang, ASan/UBSan and Docker build verification.

### Changed

- Build uses C++20 and honors `CXX`, `CPPFLAGS`, `CXXFLAGS` and `LDFLAGS`.
  `-march=native` is no longer the default. Core-derived legacy files are
  isolated under `bitcoin_core/`; the on-disk serializer is retained to
  preserve the v0.2.0 database layout.
- Peer validation rejects obsolete protocol and insufficient height during
  the handshake, rather than only when selecting DNS answers. The existing
  minimum protocol 170002, mainnet/testnet magic, ports and height thresholds
  are unchanged. Successful crawler handshakes now include checkpoint validation.
- Invalid CLI values and malformed proxy configuration fail instead of silently
  falling back. Native UDP/TCP DNS, EDNS, filters, NS RRsets and active/active SOA
  behavior are preserved. No new runtime dependency for integrated DNS.

### Upgrade and validation notes

- Back up state and binaries, and perform a real-node acceptance test before
  switching either production server. The known-header check is not full
  blockchain consensus validation. Old stored peers must be revalidated.
- Existing v0.2.0 systemd settings continue to work. BIND/DNSSEC is optional
  and must be tested separately before changing delegation or publishing DS.
- No LitecoinZ Core protocol change is required. Test new checkpoints against
  synchronized Core nodes before production rollout.

## [0.2.0] - 2026-12-07

### Added

- Independent mainnet bootstrap using the two operator-maintained peers;
  repeatable `--seednode` overrides and explicit testnet bootstrap.
- Authoritative DNS over UDP and TCP, with configurable numeric bind address.
- Active/active DNS deployments with up to eight authoritative nameservers,
  consistent NS RRsets and a shared SOA MNAME across independent instances.
- EDNS(0) negotiation, bounded UDP responses (up to 1232 bytes), OPT records
  in supported responses, BADVERS and FORMERR handling, and TCP fallback.
- Dedicated unprivileged systemd service, structured crawler diagnostics and
  periodic/on-shutdown database persistence.
- Offline regression tests covering the peer database, mainnet/testnet P2P,
  DNS framing, EDNS, truncation and 20,000 deterministic DNS packet mutations.
- Central application version, `--version` (`-V`), startup banner and matching
  P2P user agent `/litecoinz-seeder:0.2.0/`.

### Changed

- Default crawler pool reduced to eight threads; each DNS transport uses four
  threads by default.
- Native libc `strlcpy()` replaces the legacy implementation. Linux builds
  require glibc 2.38 or newer; the Docker base image is Ubuntu 24.04 LTS.
- Docker DNS defaults now match the LitecoinZ mainnet authoritative deployment.
- Mainnet and testnet use independent state files; peer record format is now 5.
  Older records can be read but must be revalidated before DNS publication.

### Fixed

- Circular DNS bootstrap dependency and obsolete Tor v2 bootstrap address.
- Peer service flags are taken from the P2P version handshake, including the
  NODE_NETWORK and NODE_WITNESS requirements of the `x9` DNS filter.
- Expired ignore handling, `--wipeignore`, repeated `getaddr` discovery and
  removal of ineligible peers from DNS answers.
- Publication of unverified, private, Tor or otherwise ineligible peer addresses.
- Testnet network magic and minimum compatible peer protocol version.
- DNS NS/SOA consistency, negative answers, complete RRsets, malformed query
  parsing and the missing EDNS OPT record.
- Modern glibc build conflicts and Makefile installation target.

### Upgrade notes

- Back up `dnsseed.dat` (and testnet equivalents, if used) before upgrading
  from older releases. Older binaries cannot read the new peer record format.
- For redundant seeders, configure the same ordered nameserver list, zone and
  SOA mailbox on every instance; each crawler keeps its own database.
- Allow inbound UDP/TCP 53 and outbound P2P connections. See the README for
  systemd setup, DNS delegation and verification commands.
- No LitecoinZ Core 3.0.4 update is required for mainnet DNS discovery.
- EDNS(0) support does not sign the zone. DNSSEC signing, DNS Cookies, ECS,
  TSIG and zone transfers are not implemented.
