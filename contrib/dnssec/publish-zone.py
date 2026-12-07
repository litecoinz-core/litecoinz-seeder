#!/usr/bin/env python3
"""Copy a fresh, strictly validated exporter snapshot into BIND's private zone dir.

Run as the BIND account via a root-owned systemd unit, never as the crawler.
No shell evaluation, no $INCLUDE, no write access to signing keys by the seeder.
"""
import argparse
import hashlib
import ipaddress
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import time

MAX_BYTES = 4 * 1024 * 1024
OWNER = re.compile(r'@|x[1-9a-f][0-9a-f]{0,15}')
META = '; litecoinz-seeder serial='


def fqdn(name):
    if len(name) > 254 or not name.endswith('.'):
        return False
    return all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
               for label in name[:-1].split('.'))


def validate(data, zone):
    """Accept only the exact restricted grammar produced by zone.cpp."""
    lines = data.decode('ascii').split('\n')
    if len(lines) < 6 or lines[-1] != '' or not lines[0].startswith(META):
        raise ValueError('invalid zone export metadata')
    serial = lines[0][len(META):]
    if not re.fullmatch(r'[0-9]{1,10}', serial) or int(serial) > 0xffffffff:
        raise ValueError('invalid serial')
    if not fqdn(zone + '.') or lines[1] != '$ORIGIN ' + zone + '.':
        raise ValueError('zone origin mismatch')
    if not re.fullmatch(r'\$TTL [0-9]{1,2}', lines[2]) or not 1 <= int(lines[2][5:]) <= 60:
        raise ValueError('invalid TTL')
    soa = lines[3].split(' ')
    if (len(soa) != 13 or soa[:4] != ['@','3600','IN','SOA'] or not fqdn(soa[4])
            or not fqdn(soa[5]) or soa[6:] != ['(',serial,'3600','600','86400',lines[2][5:],')']):
        raise ValueError('invalid SOA')
    names = []
    records = set()
    for line in lines[4:-1]:
        if line.startswith('@ 3600 IN NS '):
            ns = line[13:]
            if not fqdn(ns) or ns in names or len(names) >= 8:
                raise ValueError('invalid NS record')
            names.append(ns)
            continue
        parts = line.split(' ', 3)
        if len(parts) != 4 or not OWNER.fullmatch(parts[0]) or parts[1] != 'IN':
            raise ValueError('unexpected zone record')
        if parts[2] in ('A','AAAA'):
            ip = ipaddress.ip_address(parts[3])
            if ip.version != (4 if parts[2] == 'A' else 6):
                raise ValueError('address family mismatch')
            if not ip.is_global or ip.is_multicast:
                raise ValueError('non-public peer address')
        elif parts[2] != 'TXT' or parts[0] == '@' or parts[3] != '"no eligible peers"':
            raise ValueError('unsupported record type')
        if line in records:
            raise ValueError('duplicate record')
        records.add(line)
    if not names or names[0] != soa[4]:
        raise ValueError('missing or inconsistent NS/MNAME')
    return int(serial)


def read_export(path, max_age):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise ValueError('not a bounded regular export file')
        if not -5 <= time.time() - info.st_mtime <= max_age:
            raise ValueError('stale export: investigate crawler before reloading')
        data = f.read(MAX_BYTES+1)
        if len(data) > MAX_BYTES:
            raise ValueError('oversized zone export')
        return data


def atomic_write(path, data, check=None):
    path = pathlib.Path(path)
    with tempfile.NamedTemporaryFile(prefix='.zone-', dir=path.parent, delete=False) as f:
        tmp = pathlib.Path(f.name)
        try:
            os.fchmod(f.fileno(), 0o640)
            f.write(data); f.flush(); os.fsync(f.fileno())
            if check: check(str(tmp))
            os.replace(tmp, path)
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try: os.fsync(dfd)
            finally: os.close(dfd)
        finally:
            tmp.unlink(missing_ok=True)


def publish(source, destination, zone, max_age, run=subprocess.run):
    dest = pathlib.Path(destination)
    data = read_export(source, max_age)
    serial = validate(data, zone)
    digest = hashlib.sha256(data).hexdigest().encode('ascii') + b'\n'
    marker = dest.with_name(dest.name + '.reload-ok')
    if marker.is_file() and marker.read_bytes() == digest and dest.is_file() and dest.read_bytes() == data:
        return serial, False
    atomic_write(dest, data, lambda path: run(['named-checkzone','-q',zone,path],check=True,timeout=30))
    # Keep the marker unchanged on failure so the next timer invocation retries.
    run(['rndc','reload',zone],check=True,timeout=30)
    atomic_write(marker, digest)
    return serial, True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source')
    parser.add_argument('destination')
    parser.add_argument('zone')
    parser.add_argument('--max-age', type=int, default=300)
    parser.add_argument('--initialize', action='store_true', help='validate and create the initial private file, without RNDC')
    args = parser.parse_args()
    if args.max_age < 10: parser.error('--max-age must be at least 10 seconds')
    if args.initialize:
        dest = pathlib.Path(args.destination)
        if dest.exists() or dest.is_symlink(): parser.error('initial destination already exists')
        data = read_export(args.source,args.max_age)
        serial = validate(data,args.zone)
        atomic_write(dest,data,lambda path: subprocess.run(['named-checkzone','-q',args.zone,path],check=True,timeout=30))
        print(f'ZONE_INITIALIZED serial={serial}')
    else:
        serial, changed = publish(args.source,args.destination,args.zone,args.max_age)
        print(f'ZONE_PUBLISH serial={serial} reloaded={int(changed)}')


if __name__ == '__main__':
    main()
