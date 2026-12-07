# Optional BIND9 / DNSSEC deployment

The integrated DNS server remains the default. This is an **optional architecture**,
not an automatic change to an existing installation. Test on a private staging
zone/listener first. Do not publish a parent DS or replace active nameservers
until both signed authoritative endpoints, key management and failover have
been verified. A DNSSEC validation failure can make a healthy crawler unusable.

## Separation of duties

```
Unprivileged crawler -> atomic unsigned snapshot -> BIND-account publisher
                         /var/lib/litecoinz-zone      | validate, copy, reload
                                                      v
                                       BIND private zone/journal and signing keys
```

The `--zonefile` option exports SOA, all ordered NS, apex and filtered A/AAAA
RRsets, and TXT markers at empty filtered names. It never signs zones. No
`--zone-reload` shell option is implemented: a separate BIND-account service
validates the restricted zone grammar, rejects stale/symlink inputs, checks the
zone with `named-checkzone`, atomically copies the snapshot into a BIND-owned
directory and calls `rndc reload` with a fixed zone argument. No `sudo` is called
by the crawler and its `NoNewPrivileges=true` setting remains intact.

## Prepare a staging environment (Ubuntu 24.04)

Install BIND and utilities, and create directories after creating the standard
`litecoinz-seeder` service user. The example uses the production name for clarity;
use an isolated DNS zone/ports for the initial test and adapt **all** paths and
names accordingly. Do not run two DNS servers on the same address/port.

```sh
sudo apt-get install bind9 bind9-utils
sudo install -d -o litecoinz-seeder -g bind -m 2750 /var/lib/litecoinz-zone
sudo install -d -o bind -g bind -m 0750 /var/lib/bind/litecoinz-signed
sudo install -d -o bind -g bind -m 0700 /var/lib/bind/litecoinz-keys
sudo install -D -o root -g root -m 0755 contrib/dnssec/publish-zone.py \
    /usr/local/libexec/litecoinz-publish-zone.py
```

Keep the crawler **out of the bind group**. The setgid staging directory lets
BIND read the snapshot without granting the crawler membership in the group
that may read RNDC credentials. The signing key directory and BIND private
zone directory must not be writable or readable by the crawler. Confirm AppArmor
and BIND permissions locally; do not disable confinement as a workaround.

For the crawler systemd drop-in, use `ReadWritePaths=/var/lib/litecoinz-zone`
and replace `ExecStart` with the existing configured command plus:

```text
--nodns --zonefile /var/lib/litecoinz-zone/seed.zone --zone-interval 120
```

Use the existing host, ordered nameservers and SOA mailbox. `--nodns` is only
needed when the external DNS server takes over the listener. For isolated tests,
run the exporter and built-in DNS together on different listener addresses.
The first export may contain no A/AAAA until checkpoint verification succeeds.

## BIND primary

In the existing BIND `options` block for a dedicated authoritative server,
configure `recursion no;`, `minimal-responses yes;`, `allow-query { any; };`,
`allow-transfer { none; };`, and explicit listen addresses. For signed replication,
replace `allow-transfer` on the specific zone with authenticated secondary-only
permissions; do not enable open transfers.

Use `contrib/dnssec/named.conf.example` as the zone stanza. Initialize the private
zone file as the BIND account using the validated export before starting or
reloading the zone (the source must already exist and be fresh):

```sh
sudo -u bind python3 /usr/local/libexec/litecoinz-publish-zone.py \
  /var/lib/litecoinz-zone/seed.zone /var/lib/bind/litecoinz-signed/seed.zone \
  dnsseed.litecoinz.org --initialize
sudo named-checkconf
sudo named-checkzone dnsseed.litecoinz.org /var/lib/bind/litecoinz-signed/seed.zone
```

After configuring the zone and confirming BIND is running and accessible via
its local RNDC control channel, install the example publisher units:

```sh
sudo install -m 0644 contrib/dnssec/litecoinz-zone-publish.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now litecoinz-zone-publish.timer
sudo journalctl -u litecoinz-zone-publish.service --no-pager
```

The timer retries a failed reload, reports stale exports (default maximum age
300 seconds for a 120-second export interval), and does not reload identical
successfully published snapshots. Verify the service can use RNDC as `bind`.
Adjust only root-owned unit settings; do not grant RNDC permissions to the crawler.

**Staleness limitation:** while the crawler is running, empty verified sets are
exported rather than retaining stale addresses. If the crawler or exporter dies,
BIND can continue serving its last loaded zone. The publisher rejects stale
snapshots and fails its service, but does not automatically unload an already
signed zone. Monitor crawler health, export age, publisher failures and
validation on both endpoints. A production rollout needs an explicit stale-zone
withdrawal/failover policy. Do not assume DNS TTL alone removes a stale zone.

## Signed high availability and delegation

Do not independently generate unrelated signing keys on the two existing
seeders and publish a single DS. The simplest coherent signed topology is one
signing primary and one secondary serving the same signed zone through TSIG-
authenticated transfers (or a separately designed multi-signer deployment).
Keep the current two built-in authoritative seeders running until the signed
topology is independently accepted. A primary/secondary signed deployment is
not the same architecture as the current independent active/active crawlers.

Back up BIND signing keys and plan key rollover, secondary refresh/expire and
serial recovery. Verify A, AAAA, x9, NXDOMAIN, SOA, DNSKEY, RRSIG, EDNS/TCP and
failure scenarios on each authority. Check that the seeder cannot read keys or
RNDC credentials. Publish a DS in the parent zone only after validating the
child DNSKEY and signatures on **all** authorities. Verify from a validating
resolver afterwards. DS removal and cache expiry must precede an unsigned
rollback.

## Reference and scope

Adapted from the design in upstream [README-dnssec.md](https://github.com/sipa/bitcoin-seeder/blob/92d2b464702ac952cde59a29301dfcd9c1f81eb5/README-dnssec.md).
The exporter and publisher have offline regression tests; an actual BIND
signing installation, DNSSEC trust chain and public deployment are separate
acceptance steps. No existing public DNS or key configuration is changed.
