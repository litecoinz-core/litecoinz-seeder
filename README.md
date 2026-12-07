# LitecoinZ Seeder v0.2.0

See [CHANGELOG.md](CHANGELOG.md) for release notes.

The seeder discovers LitecoinZ peers via the P2P protocol and serves verified
addresses over authoritative DNS (UDP and TCP). It is not a recursive resolver.

## Build and regression tests

Linux builds require glibc 2.38 or newer for the native `strlcpy()`
function (for example, Ubuntu 24.04 LTS or Debian 13). The bundled legacy
string-copy implementations are no longer required.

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
peers through `getaddr`, checks protocol version, advertised services, height and
reachability, and publishes only routable addresses on the network's default P2P
port. A successful handshake is not a cryptographic proof of chain validity.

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
negative responses. A single `--ns` still works. The SOA serial is 2 in this
release; databases remain independent and no zone transfers are required.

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
this unsigned zone does not serve DNSSEC signatures or validate DNSSEC.
DNS Cookies, ECS, TSIG and zone transfers are not implemented. No new
configuration is required. The 1232-byte policy reduces fragmentation risk.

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
Older peer records are read, but must be revalidated before DNS publication.
Back up the database before upgrading; old binaries do not understand the new
record format. Corrupt databases are preserved and startup fails explicitly.

`BOOTSTRAP`, `PEER` and `STATS` log lines report startup candidates, handshakes,
versions, height, services, address responses and DNS eligibility. An empty `x9`
count indicates that no peer yet meets the required criteria. `--wipeban` and
`--wipeignore` clear their respective lists at startup. Ordinary connection
failures are retried; protocol abuse can still lead to a temporary ban.
