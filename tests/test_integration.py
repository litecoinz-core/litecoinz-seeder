#!/usr/bin/env python3
"""Offline integration: a mock LitecoinZ peer and real UDP/TCP DNS sockets."""
import hashlib
import pathlib
import socket
import struct
import subprocess
import tempfile
import threading
import time

BIN = pathlib.Path(__file__).resolve().parents[1] / 'litecoinz-seeder'
HOST = 'dnsseed.litecoinz.org'
NS = ['ns-seeder1.litecoinz.org', 'ns-seeder2.litecoinz.org']


def read_exact(sock, n):
    out = b''
    while len(out) < n:
        part = sock.recv(n - len(out))
        if not part:
            raise EOFError('short read')
        out += part
    return out


def message(magic, command, payload=b''):
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return magic + command.encode().ljust(12, b'\0') + struct.pack('<I', len(payload)) + checksum + payload


def read_message(sock, magic):
    head = read_exact(sock, 24)
    assert head[:4] == magic, head.hex()
    payload = read_exact(sock, struct.unpack('<I', head[16:20])[0])
    assert message(magic, head[4:16].rstrip(b'\0').decode(), payload) == head + payload
    return head[4:16].rstrip(b'\0'), payload


def address(ip, port):
    return struct.pack('<Q', 0x409) + b'\0'*10 + b'\xff\xff' + socket.inet_aton(ip) + struct.pack('>H', port)


def mock_peer(listener, magic, height, errors):
    try:
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(8)
            cmd, payload = read_message(peer, magic)
            assert cmd == b'version' and struct.unpack('<i', payload[:4])[0] == 170015
            sub = b'/LitecoinZ:mock/'
            addr = address('127.0.0.1', listener.getsockname()[1])
            version = struct.pack('<iQq', 170015, 0x409, int(time.time())) + addr*2
            version += struct.pack('<Q', 12345678) + bytes([len(sub)]) + sub + struct.pack('<i?', height, False)
            peer.sendall(message(magic, 'version', version) + message(magic, 'verack'))
            assert read_message(peer, magic)[0] == b'verack'
            assert read_message(peer, magic)[0] == b'getaddr'
            nonce = struct.pack('<Q', 1234)
            peer.sendall(message(magic, 'ping', nonce))
            assert read_message(peer, magic) == (b'pong', nonce)
            # Advertise only loopback, which must not enter the public candidate set.
            payload = b'\x01' + struct.pack('<I', int(time.time())) + addr
            peer.sendall(message(magic, 'addr', payload))
            time.sleep(2)
    except Exception as e:
        errors.append(e)


def dns_name(packet, offset):
    labels = []
    end = None
    while True:
        length = packet[offset]
        if length == 0:
            return '.'.join(labels), end if end is not None else offset + 1
        if length & 0xc0 == 0xc0:
            if end is None:
                end = offset + 2
            target = ((length & 0x3f) << 8) | packet[offset+1]
            assert target < offset
            offset = target
            continue
        assert length <= 63
        offset += 1
        labels.append(packet[offset:offset+length].decode())
        offset += length


def dns_records(response):
    _, _, questions, answers, authority, additional = struct.unpack('>6H', response[:12])
    pos = 12
    for _ in range(questions):
        _, pos = dns_name(response, pos)
        pos += 4
    sections = []
    for count in (answers, authority, additional):
        records = []
        for _ in range(count):
            owner, pos = dns_name(response, pos)
            typ, cls, ttl, size = struct.unpack_from('>HHIH', response, pos)
            pos += 10
            end = pos + size
            assert cls == 1 and end <= len(response)
            if typ == 2:
                data, pos = dns_name(response, pos)
            elif typ == 6:
                mname, pos = dns_name(response, pos)
                rname, pos = dns_name(response, pos)
                data = (mname, rname, *struct.unpack_from('>5I', response, pos))
                pos += 20
            else:
                data = response[pos:end]
                pos = end
            assert pos == end
            records.append((owner, typ, ttl, data))
        sections.append(records)
    assert pos == len(response)
    return sections


def dns_query(port, name, typ=1, tcp=False, records=False):
    question = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\0'
    data = struct.pack('>6H', 0x1234, 0x100, 1, 0, 0, 0) + question + struct.pack('>HH', typ, 1)
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(('127.0.0.1', port))
        if tcp:
            sock.sendall(struct.pack('>H', len(data)) + data)
            response = read_exact(sock, struct.unpack('>H', read_exact(sock, 2))[0])
        else:
            sock.sendall(data)
            response = sock.recv(4096)
    ident, flags, questions, answers, authority, _ = struct.unpack('>6H', response[:12])
    assert ident == 0x1234 and flags & 0x8000 and not flags & 0x80
    if records:
        return flags, *dns_records(response)
    return flags, questions, answers, authority


def run(testnet, ns_args, expected_ns, truncated=False):
    magic = bytes.fromhex('fe90865d' if testnet else 'd8cfcd93')
    height = 700000
    errors = []
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener, socket.socket() as reservation:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(10)
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
        reservation.close()
        t = threading.Thread(target=mock_peer, args=(listener, magic, height, errors), daemon=True)
        t.start()
        args = [str(BIN), '--host', HOST, '--mbox', 'hostmaster.example.com',
                '--bind', '127.0.0.1', '--port', str(port), '--threads', '1', '--dnsthreads', '1',
                '--seednode', '127.0.0.1:' + str(listener.getsockname()[1])]
        args += ns_args
        if testnet:
            args.append('--testnet')
        with open(pathlib.Path(tmp) / 'log', 'w+') as log:
            p = subprocess.Popen(args, cwd=tmp, stdout=log, stderr=subprocess.STDOUT)
            try:
                for _ in range(50):
                    try:
                        flags, q, a, ns = dns_query(port, HOST, 2, tcp=True)
                        assert flags & 0x400 and q == 1 and a == len(expected_ns)
                        break
                    except (OSError, EOFError):
                        assert p.poll() is None
                        time.sleep(.1)
                else:
                    raise AssertionError('DNS not started')
                soa = (expected_ns[0], 'hostmaster.example.com', 2, 3600, 600, 86400, 60)
                expected_records = [(HOST, 2, 3600, name) for name in expected_ns]
                for tcp in (False, True):
                    flags, answers, authority, _ = dns_query(port, HOST, typ=2, tcp=tcp, records=True)
                    assert flags & 0x400 and flags & 15 == 0 and not authority
                    if truncated and not tcp:
                        assert flags & 0x200 and not answers  # no partial RRset
                    else:
                        assert not flags & 0x200 and answers == expected_records, answers
                    flags, answers, authority, _ = dns_query(port, HOST, typ=6, tcp=tcp, records=True)
                    assert flags & 0x400 and flags & 15 == 0 and answers == [(HOST, 6, 3600, soa)]
                    assert not authority
                    flags, answers, authority, _ = dns_query(port, HOST, typ=255, tcp=tcp, records=True)
                    assert flags & 0x400 and flags & 15 == 0
                    if not (truncated and not tcp):
                        assert answers == expected_records + [(HOST, 6, 3600, soa)]
                    else:
                        assert flags & 0x200 and all(rr[1] != 2 for rr in answers)
                    for label, typ, rcode in [('x9.', 1, 0), ('x99.', 1, 3), ('x9.', 2, 0), ('x9.', 6, 0)]:
                        flags, answers, authority, _ = dns_query(port, label + HOST, typ=typ, tcp=tcp, records=True)
                        assert flags & 0x400 and flags & 15 == rcode and not answers
                        assert authority == [(HOST, 6, 60, soa)]
                    flags, q, a, ns = dns_query(port, 'unrelated.example.com', tcp=tcp)
                    assert flags & 15 == 5
                t.join(12)
                assert not t.is_alive() and not errors, errors
                # The mock has completed its handshake; allow the worker to commit.
                for _ in range(30):
                    log.seek(0)
                    if 'addr_response=1' in log.read():
                        break
                    time.sleep(.1)
                else:
                    raise AssertionError('No completed address exchange')
            finally:
                p.terminate()
                if p.wait(timeout=10) != 0:
                    log.seek(0)
                    raise AssertionError(log.read())
            dump = pathlib.Path(tmp) / ('dnsseed-testnet.dump' if testnet else 'dnsseed.dump')
            assert dump.is_file()
            rows = dump.read_text().splitlines()
            assert len(rows) == 2 and '00000409' in rows[1], rows
            # The loopback peer is never publishable.
            assert rows[1].split()[1] == '0', rows
            print('PASS:', 'testnet' if testnet else 'mainnet', 'P2P version/verack/getaddr/ping; UDP/TCP DNS NS/SOA/NODATA/NXDOMAIN; shutdown persistence', 'NS count=' + str(len(expected_ns)))


if __name__ == '__main__':
    # Both active instances have the same canonical NS order and SOA MNAME.
    run(False, ['--ns', ','.join(NS)], NS)
    run(True, ['--ns', NS[0].upper() + '.', '--ns', NS[1], '--ns', NS[0]], NS)
    run(False, ['--ns', 'ns.example.com'], ['ns.example.com'])
    # A large RRset must be complete over TCP and never partial over UDP.
    long_ns = ['ns%d.' % i + 'a'*63 + '.' + 'b'*63 + '.example.com' for i in range(6)]
    run(False, ['--ns', ','.join(long_ns)], long_ns, truncated=True)
    with tempfile.TemporaryDirectory() as tmp:
        for bad in ('', ',', NS[0] + ',', '.' + NS[0], 'a..b', 'a b', '-a.example.com', 'a-.example.com',
                    'a'*64 + '.example.com', ','.join('ns%d.example.com' % i for i in range(9))):
            result = subprocess.run([str(BIN), '--ns', bad], cwd=tmp, capture_output=True, timeout=3)
            assert result.returncode == 1 and b'Invalid --ns list' in result.stderr, (bad, result.stderr)
    print('PASS: invalid NS lists rejected; duplicate/case/trailing-dot normalization; UDP RRset truncation')
