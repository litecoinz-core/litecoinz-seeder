# LitecoinZ Seeder v0.3.0

See [CHANGELOG.md](CHANGELOG.md) for release notes.

The seeder discovers LitecoinZ peers via the P2P protocol and serves verified
addresses over authoritative DNS (UDP and TCP). It is not a recursive resolver.

## Build and regression tests

Linux builds require a C++20 compiler (GCC or Clang), glibc 2.38 or newer
(for example, Ubuntu 24.04 LTS or Debian 13), Boost headers and OpenSSL.
The retained database format requires little-endian Linux with 64-bit `time_t`.
The default build no longer uses `-march=native`; for an explicitly local,
CPU-specific build use `make CXXFLAGS="-O3 -g0 -march=native"` after `make clean`.
Use `make CXX=clang++` to select Clang. When switching compiler or flags, clean
before rebuilding. GitHub Actions covers GCC, Clang, ASan/UBSan and Docker.

On supported Ubuntu/Debian releases:

```sh
sudo apt-get install build-essential libboost-dev libssl-dev python3
make -j"$(nproc)"
make test
sudo make install
litecoinz-seeder --version
```

The application version is defined in `version.h` and is used by `--version`,
the startup banner and the P2P user agent. It is independent of the P2P
protocol version and the database serialization format. Update `version.h`,
this release heading and the changelog when preparing a new release.

The mainnet bootstrap uses two operator-maintained peers, `51.195.103.81:29333`
and `145.239.87.173:29333`. No DNS lookup of the seed's own zone is required.
These are candidates, not unconditional DNS answers. The seeder learns additional
peers through `getaddr`, checks protocol version, advertised services, height,
reachability and a known LitecoinZ block header, and publishes only eligible
routable addresses on the network's default P2P port.

### Known-block verification and P2P limits

Every successful crawl now requires `version`/`verack` and a matching response to
`getheaders` for a known LitecoinZ checkpoint. The default hashes are those in
LitecoinZ Core v3.0.4 `chainparams.cpp`: mainnet height 603615 and testnet height
4959. The Equihash header parser hashes the entire serialized header (140-byte
prefix, CompactSize solution length and the solution, not the trailing zero
transaction count). Both the 200,9 and 144,5 solution formats are supported.
This verifies possession of the expected header, not independent validation of
proof of work, chainwork, current tip or the complete blockchain. A hostile
peer could know the header without actually maintaining the chain.

`--knownblock <hash>` overrides the checkpoint; supply exactly 64 hexadecimal
digits (nonzero), in normal display order. Do not select an arbitrary hash in
production; use a trusted LitecoinZ checkpoint confirmed by independently
synchronized nodes. The network magic, P2P port, protocol version 170015 and
minimum peer protocol version 170002 are unchanged. Nodes that are still syncing
may not respond to `getheaders` and are deliberately not published.

The 30-second handshake budget includes TCP/proxy negotiation and all reads and
writes; the entire connection is limited to 60 seconds using a monotonic clock.
P2P message payloads are limited to 256 KiB, user agents to 256 bytes, `addr`
messages to 1,000 entries and `inv` messages to 5,000. Invalid framing, checksum,
lengths, checkpoint replies and unsolicited transaction inventory are rejected.
Proxy input/output tolerates partial TCP transfers and has the same deadline.
`PEER handshake=1` now means successful handshake **and** checkpoint verification.

Before upgrading both production seeders, test the default checkpoints against
real synchronized nodes in an isolated state directory. A missing or mismatched
header is fail-closed; an empty DNS answer is preferable to an unverified peer.
Do not publish the release tag until that acceptance test passes.

`--seednode HOST[:PORT]` (repeatable) replaces the default bootstrap set. Testnet
requires an explicit seed list (`--testnet --seednode ...`). Use brackets around
an IPv6 address with a custom port. Testnet and mainnet databases are separate.
Tor v2 is obsolete and not supported. Private/loopback seeds can be supplied for
local crawling, but are never published in DNS.

## Run

For a local, unprivileged smoke test using the two mainnet bootstrap addresses:

```sh
mkdir -p ~/seeder-state
cd ~/seeder-state
/path/to/litecoinz-seeder --host dnsseed.litecoinz.org \
  --ns ns.example.com --mbox hostmaster.litecoinz.org \
  --bind 127.0.0.1 --port 5353
```

Replace `ns.example.com` with the actual authoritative nameserver hostname for
production. Each nameserver's A/AAAA record must point to its own server, and
the parent DNS zone must delegate `dnsseed.litecoinz.org` to every authoritative
nameserver using NS records. Set glue records if required. The SOA mailbox uses a dot instead of
`@`. Do not replace the DNS delegation with a static A record on the seed zone.

### Independent authoritative seeders (active/active)

Configure the **same ordered nameserver list**, seed host and mailbox on every
instance. `--ns` accepts a comma-separated list or repeated arguments (up to
8 distinct hostnames). The first name is the SOA MNAME for all positive and
negative responses. A single `--ns` still works. The built-in SOA serial remains 2;
databases remain independent and no zone transfers are required in built-in mode.

For the systemd unit, use the same value of `SEED_NS` on both servers:

```sh
SEED_NS=ns-seeder1.litecoinz.org,ns-seeder2.litecoinz.org
```

Only `SEED_BIND` differs (the local public IP on each VPS). Publish DNS-only A
records for both names and matching NS records in the parent zone. Check the
complete apex NS RRset and SOA directly against each server before changing the
parent delegation. Peer A/AAAA responses can differ as each crawler independently
validates its own peer set. No shared database or changes to the wallet are needed.

Check responses using `dig`:

```sh
dig @127.0.0.1 -p 5353 dnsseed.litecoinz.org A +norecurse
dig @127.0.0.1 -p 5353 x9.dnsseed.litecoinz.org A +norecurse
dig @127.0.0.1 -p 5353 x9.dnsseed.litecoinz.org A +norecurse +tcp
```

### EDNS(0) and DNS transport

The server implements basic EDNS(0) negotiation (RFC 6891). UDP replies
without OPT are limited to 512 bytes. For EDNS queries, the limit is the
smaller of the client-advertised size (at least 512) and 1232 bytes; every
EDNS reply, including errors and truncation, includes an OPT record when
its request OPT can be parsed. TCP is not limited by the advertised UDP
size. Unknown options/flags are ignored, malformed OPTs yield FORMERR,
and unsupported EDNS versions yield BADVERS. The DO bit is echoed, but
this unsigned built-in zone does not serve DNSSEC signatures or validate DNSSEC.
DNS Cookies, ECS, TSIG and zone transfers are not implemented by the built-in
server. No new configuration is required for the existing UDP/TCP service.
The 1232-byte policy reduces fragmentation risk.

### Optional external DNS / DNSSEC

`--nodns` disables the integrated DNS listener. `--zonefile <path>` writes a
complete unsigned zone snapshot (all configured NS, SOA and verified peer
filters) atomically, starting with an empty snapshot until peers are validated.
`--zone-interval <seconds>` selects a 10–86400 second interval (default 120).
The exporter retains its serial across restarts and removes peer RRsets when no
peer is eligible. Built-in DNS can run simultaneously for testing.

See [README-dnssec.md](README-dnssec.md) for the optional BIND9 handoff and
DNSSEC design. The seeder does not sign zones itself or execute reload commands.
Do not change the existing production DNS delegation or publish DS records
until a separate BIND/DNSSEC acceptance test is complete.

```sh
dig @127.0.0.1 -p 5353 dnsseed.litecoinz.org NS +edns=0 +bufsize=1232 +norecurse
dig @127.0.0.1 -p 5353 dnsseed.litecoinz.org NS +noedns +norecurse
dig @127.0.0.1 -p 5353 dnsseed.litecoinz.org NS +edns=1 +noednsneg +norecurse
```

`x9` requires both NODE_NETWORK (1) and NODE_WITNESS (8), as requested by
LitecoinZ Core. A correctly functioning seeder can return NOERROR with no
answers if no peer is currently eligible. It must not fabricate a response.
Peer service flags are taken from the version handshake, not DNS or gossip.

For production, bind to the server's specific public IP (e.g. `51.195.103.81`),
not a wildcard if another service such as systemd-resolved listens on loopback.
Allow inbound UDP/TCP 53, and outbound TCP to the P2P port. Both seed nodes must
actually accept P2P connections on TCP 29333. The default crawler pool is eight
threads (`--threads`); four threads per DNS transport (`--dnsthreads`).

The supplied systemd unit in `contrib/init/` runs as a dedicated unprivileged
`litecoinz-seeder` system account (create it before use), uses only
CAP_NET_BIND_SERVICE, and stores state in `/var/lib/litecoinz-seeder`. Copy
`litecoinz-seeder.default` to `/etc/default/litecoinz-seeder` and edit the
nameserver, host, mailbox and bind IP before enabling the unit. Do not disable
systemd-resolved merely to run the seeder.

## Diagnostics and state

The working directory contains `dnsseed.dat`, `dnsseed.dump`, `dnsstats.log`
(or their testnet equivalents). State is saved every minute and on SIGINT/SIGTERM.
The v0.2.0 record format (database version 0, peer record version 5) is
unchanged. The regression suite reads a fixture produced by the actual v0.2.0
serializer. Restored peers must pass fresh checkpoint validation before DNS
publication. Back up the database before upgrading or rolling back; earlier
versions predating v0.2.0 may not understand record format 5. Corrupt databases are preserved and startup fails explicitly.

`BOOTSTRAP`, `PEER` and `STATS` log lines report startup candidates, handshakes,
versions, height, services, address responses and DNS eligibility. An empty `x9`
count indicates that no peer yet meets the required criteria. `--wipeban` and
`--wipeignore` clear their respective lists at startup. Ordinary connection
failures are retried; protocol abuse can still lead to a temporary ban.

## Upstream integration and validation

This version selectively adapts concepts from `sipa/bitcoin-seeder` at
`92d2b464702ac952cde59a29301dfcd9c1f81eb5` (PRs #127, #129 and #130).
See [UPSTREAM.md](UPSTREAM.md) for the mapping and deliberately retained
LitecoinZ-specific differences. No full upstream merge was performed.
The wire codec uses C++20 bounded spans and explicit little-endian fields;
the Core-derived legacy disk serializer is isolated under `bitcoin_core/` to
preserve the existing on-disk format.
