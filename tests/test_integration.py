#!/usr/bin/env python3
"""Offline integration: a mock LitecoinZ peer and real UDP/TCP DNS sockets."""
import hashlib
import pathlib
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

BIN = pathlib.Path(__file__).resolve().parents[1] / 'litecoinz-seeder'
HOST = 'dnsseed.litecoinz.org'
NS = ['ns-seeder1.litecoinz.org', 'ns-seeder2.litecoinz.org']
# Keep tests tied to the release metadata, not a second hard-coded version.
VERSION_HEADER = (BIN.parent / 'version.h').read_text()
VERSION = '.'.join(re.search(r'^#define SEEDER_VERSION_' + part + r' (\d+)$',
                             VERSION_HEADER, re.MULTILINE).group(1)
                   for part in ('MAJOR', 'MINOR', 'PATCH'))
BANNER = 'LitecoinZ Seeder v' + VERSION
USER_AGENT = ('/litecoinz-seeder:' + VERSION + '/').encode('ascii')
FIXTURES = pathlib.Path(__file__).parent / 'fixtures'

def header_fixture(testnet=False):
    name = 'testnet' if testnet else 'mainnet'
    return bytes.fromhex((FIXTURES / (name + '-genesis-header.hex')).read_text())

def header_hash(header):
    return hashlib.sha256(hashlib.sha256(header).digest()).digest()


def test_version():
    with tempfile.TemporaryDirectory() as tmp:
        for option in ('--version', '-V'):
            result = subprocess.run([str(BIN), option], cwd=tmp, capture_output=True, timeout=3)
            assert result.returncode == 0 and not result.stderr, result
            assert result.stdout == (BANNER + '\n').encode(), result.stdout
        help_result = subprocess.run([str(BIN), '--help'], cwd=tmp, capture_output=True, timeout=3)
        assert help_result.returncode == 0, help_result
        assert BANNER.encode() in help_result.stdout + help_result.stderr
        assert b'--version' in help_result.stdout + help_result.stderr
        assert not list(pathlib.Path(tmp).iterdir()), 'version/help created state files'
    assert (BIN.parent / 'README.md').read_text().splitlines()[0] == '# ' + BANNER
    assert '## [' + VERSION + ']' in (BIN.parent / 'CHANGELOG.md').read_text()
    print('PASS: CLI version, help, release metadata and side-effect-free version query')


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


def mock_peer(listener, magic, height, errors, header):
    try:
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(8)
            cmd, payload = read_message(peer, magic)
            assert cmd == b'version' and struct.unpack('<i', payload[:4])[0] == 170015
            # Version header (20 bytes), two network addresses (26 each), nonce (8),
            # then a CompactSize-prefixed user agent and the height/relay fields.
            assert len(USER_AGENT) < 253
            assert payload[80] == len(USER_AGENT), payload
            assert payload[81:81+len(USER_AGENT)] == USER_AGENT, payload
            sub = b'/LitecoinZ:mock/'
            addr = address('127.0.0.1', listener.getsockname()[1])
            version = struct.pack('<iQq', 170015, 0x409, int(time.time())) + addr*2
            version += struct.pack('<Q', 12345678) + bytes([len(sub)]) + sub + struct.pack('<i?', height, False)
            peer.sendall(message(magic, 'version', version) + message(magic, 'verack'))
            assert read_message(peer, magic)[0] == b'verack'
            cmd, req = read_message(peer, magic)
            assert cmd == b'getheaders' and req == struct.pack('<i', 170015) + b'\0' + header_hash(header), (cmd, req.hex())
            assert read_message(peer, magic)[0] == b'getaddr'
            peer.sendall(message(magic, 'headers', b'\x01' + header + b'\0'))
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
            assert (typ == 41 or cls == 1) and end <= len(response)
            if typ == 2:
                data, pos = dns_name(response, pos)
            elif typ == 6:
                mname, pos = dns_name(response, pos)
                rname, pos = dns_name(response, pos)
                data = (mname, rname, *struct.unpack_from('>5I', response, pos))
                pos += 20
            elif typ == 41:
                data = (cls, response[pos:end])
                pos = end
            else:
                data = response[pos:end]
                pos = end
            assert pos == end
            records.append((owner, typ, ttl, data))
        sections.append(records)
    assert pos == len(response)
    return sections


def wire_name(name):
    return b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\0'


def opt_record(size=1232, version=0, flags=0, options=b'', owner=b'\0', rdlen=None):
    return owner + struct.pack('>HHIH', 41, size, version << 16 | flags,
                               len(options) if rdlen is None else rdlen) + options


def query_packet(name=HOST, typ=1, cls=1, flags=0x100, additional=(), answer=(), authority=(), tail=b''):
    question = wire_name(name) + struct.pack('>HH', typ, cls)
    return (struct.pack('>6H', 0x1234, flags, 1, len(answer), len(authority), len(additional))
            + question + b''.join(answer + authority + additional) + tail)


def exchange(port, data, tcp=False):
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(('127.0.0.1', port))
        if tcp:
            sock.sendall(struct.pack('>H', len(data)) + data)
            response = read_exact(sock, struct.unpack('>H', read_exact(sock, 2))[0])
        else:
            sock.sendall(data)
            response = sock.recv(4096)
    return response


def dns_query(port, name, typ=1, tcp=False, records=False):
    response = exchange(port, query_packet(name, typ), tcp)
    ident, flags, questions, answers, authority, _ = struct.unpack('>6H', response[:12])
    assert ident == 0x1234 and flags & 0x8000 and not flags & 0x80
    if records:
        return flags, *dns_records(response)
    return flags, questions, answers, authority


def test_edns(port, expected_ns, soa, large):
    ns_records = [(HOST, 2, 3600, name) for name in expected_ns]

    def check(packet, tcp=False, rcode=0, opt=True, do=False, tc=False):
        response = exchange(port, packet, tcp)
        ident, flags, qd, an, ns, ar = struct.unpack_from('>6H', response)
        assert ident == 0x1234 and flags & 0x8000 and not flags & 0x80
        assert not flags & 0x20  # never claim DNSSEC validation
        assert bool(flags & 0x200) == tc, (flags, tc)
        answers, authority, additional = dns_records(response)
        if opt:
            assert additional == [('', 41, (rcode >> 4) << 24 | (0x8000 if do else 0), (1232, b''))], additional
        else:
            assert not additional
        assert flags & 15 == rcode & 15, (flags, rcode)
        if qd == 1:
            _, end = dns_name(packet, 12)
            assert response[12:end+4] == packet[12:end+4]
        return response, answers, authority

    for tcp in (False, True):
        for size in (0, 511, 512, 1232, 4096, 65535):
            # Large NS sets truncate at legacy limits but fit with EDNS 1232.
            tc = large and not tcp and size < 1232
            response, answers, authority = check(query_packet(typ=2, additional=(opt_record(size),)), tcp, tc=tc)
            assert answers == ([] if tc else ns_records) and not authority
            if not tcp:
                assert len(response) <= min(1232, max(512, size))
        # Unknown option, zero-length option, padding and reserved EDNS flags.
        options = struct.pack('>HH', 65001, 3) + b'abc' + struct.pack('>HH', 65002, 0)
        options += struct.pack('>HH', 12, 16) + bytes(16)
        response, answers, authority = check(query_packet(typ=2, flags=0x110,
            additional=(opt_record(flags=0xffff, options=options),)), tcp, do=True)
        assert answers == ns_records and not authority and struct.unpack_from('>H', response, 2)[0] & 0x10
        for version in (1, 255):
            _, answers, authority = check(query_packet(typ=2, additional=(opt_record(version=version),)), tcp, rcode=16)
            assert not answers and not authority
        for name, typ, cls, rcode in ((HOST, 6, 1, 0), ('x9.'+HOST, 1, 1, 0),
                ('x99.'+HOST, 1, 1, 3), ('outside.example.com', 1, 1, 5), (HOST, 1, 3, 5),
                (HOST, 252, 1, 5), (HOST, 251, 1, 5)):
            _, answers, authority = check(query_packet(name, typ, cls, additional=(opt_record(),)), tcp, rcode=rcode)
            if typ == 6:
                assert answers == [(HOST, 6, 3600, soa)] and not authority
            elif rcode in (0, 3):
                assert not answers and authority == [(HOST, 6, 60, soa)]
            else:
                assert not answers and not authority
        # Unknown opcode must be echoed, with NOTIMP and OPT.
        response, _, _ = check(query_packet(flags=0x7900, additional=(opt_record(),)), tcp, rcode=4)
        assert struct.unpack_from('>H', response, 2)[0] & 0x7800 == 0x7800
        # A non-OPT additional RR with a compressed owner is safely skipped.
        extra = b'\xc0\x0c' + struct.pack('>HHIH', 65000, 1, 0, 2) + b'xx'
        _, answers, _ = check(query_packet(typ=2, additional=(extra, opt_record())), tcp)
        assert answers == ns_records
        # Reject malformed EDNS with an OPT in FORMERR when recognizable.
        for packet in (
                query_packet(additional=(opt_record(), opt_record())),
                query_packet(additional=(opt_record(owner=wire_name('bad')),)),
                query_packet(additional=(opt_record(options=b'\x00'),)),
                query_packet(additional=(opt_record(options=struct.pack('>HH', 65000, 5) + b'x'),)),
                query_packet(additional=(opt_record(rdlen=1),)),
                query_packet(answer=(opt_record(),)),
                query_packet(authority=(opt_record(),)),
                query_packet(additional=(opt_record(),), tail=b'x')):
            _, answers, authority = check(packet, tcp, rcode=1)
            assert not answers and not authority
        # Invalid compression, truncated record header, undeclared tail.
        for packet in (query_packet(additional=(b'\xc0\xff',)),
                       query_packet(additional=(b'\0\x00\x29',)),
                       query_packet(tail=b'xyz')):
            check(packet, tcp, rcode=1, opt=False)
        # RFC 9619: empty QUERY is allowed; multiple questions are not.
        empty = struct.pack('>6H', 0x1234, 0x100, 0, 0, 0, 1) + opt_record()
        _, answers, authority = check(empty, tcp)
        assert not answers and not authority
        check(struct.pack('>6H', 0x1234, 0x100, 2, 0, 0, 0), tcp, rcode=1, opt=False)
        # No OPT in responses to classic DNS.
        check(query_packet(typ=2), tcp, opt=False, tc=large and not tcp)
        # Overlong name and compressed first question cannot be parsed.
        header = struct.pack('>6H', 0x1234, 0x100, 1, 0, 0, 0)
        for question in (b'\xc0\x0c', wire_name('.'.join(['a'*63]*4))):
            check(header + question + struct.pack('>HH', 1, 1), tcp, rcode=1, opt=False)
    print('PASS: EDNS0 UDP/TCP, payload negotiation, OPT/DO/CD, BADVERS, FORMERR, negative answers, truncation, classic DNS')


def run(testnet, ns_args, expected_ns, truncated=False):
    magic = bytes.fromhex('fe90865d' if testnet else 'd8cfcd93')
    height = 700000
    header = header_fixture(testnet)
    errors = []
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener, socket.socket() as reservation:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        listener.settimeout(10)
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
        reservation.close()
        t = threading.Thread(target=mock_peer, args=(listener, magic, height, errors, header), daemon=True)
        t.start()
        args = [str(BIN), '--host', HOST, '--mbox', 'hostmaster.example.com',
                '--bind', '127.0.0.1', '--port', str(port), '--threads', '1', '--dnsthreads', '1',
                '--seednode', '127.0.0.1:' + str(listener.getsockname()[1]),
                '--knownblock', header_hash(header)[::-1].hex()]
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
                if not testnet:
                    test_edns(port, expected_ns, soa, truncated)
                t.join(12)
                assert not t.is_alive() and not errors, errors
                # The mock has completed its handshake; allow the worker to commit.
                for _ in range(30):
                    log.seek(0)
                    output = log.read()
                    if 'addr_response=1' in output:
                        assert output.splitlines()[0] == BANNER, output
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
            print('PASS:', 'testnet' if testnet else 'mainnet', 'P2P version/verack/getheaders/headers/getaddr/ping; UDP/TCP DNS NS/SOA/NODATA/NXDOMAIN; shutdown persistence', 'NS count=' + str(len(expected_ns)))


if __name__ == '__main__':
    test_version()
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
