# Changelog

Notable changes to LitecoinZ Seeder are recorded in this file.
Application releases use `MAJOR.MINOR.PATCH` version numbers independently
of the P2P protocol and on-disk database versions.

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
