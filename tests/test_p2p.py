#!/usr/bin/env python3
"""Offline peer enforcement and fragmented SOCKS5 tests; no public connections."""
import concurrent.futures
import pathlib
import socket
import struct
import subprocess
import tempfile
import threading
import time
from test_integration import (BIN, HOST, NS, address, header_fixture, header_hash,
                              message, read_exact, read_message, dns_query)

MAGIC = bytes.fromhex('d8cfcd93')
CHECKPOINT = '000005d20b3b77090a5b04a9ea7143a363da1da282c5eaefedb20ff0309eb314'
TARGET = '51.195.103.81'
HEADER = header_fixture()


def fragmented(sock, data):
    for i in range(0, len(data), 31):
        sock.sendall(data[i:i+31])


def peer_version(agent=b'/LitecoinZ:mock/', proto=170015, height=700000, encoded_agent=None):
    a = address(TARGET, 29333)
    if encoded_agent is None:
        encoded_agent = bytes([len(agent)]) + agent
    return (struct.pack('<iQq', proto, 0x409, int(time.time())) + a*2 +
            struct.pack('<Q', 0x1234) + encoded_agent + struct.pack('<i?', height, False))


def mock(listener, mode, errors):
    try:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(4)
            # This SOCKS server impersonates a public endpoint on localhost only.
            assert read_exact(conn, 3) == b'\x05\x01\x00'
            conn.sendall(b'\x05')
            time.sleep(.015)
            conn.sendall(b'\x00')
            assert read_exact(conn, 4) == b'\x05\x01\x00\x03'
            count = read_exact(conn, 1)[0]
            assert read_exact(conn, count).decode() == TARGET
            assert read_exact(conn, 2) == struct.pack('>H', 29333)
            if mode == 'proxy_reject':
                conn.sendall(b'\x05\x01\x00\x01')
                return
            # SOCKS5 domain reply >127 bytes, fragmented; catches signed-char and partial recv bugs.
            conn.sendall(b'\x05\x00\x00\x03')
            time.sleep(.015)
            conn.sendall(bytes([200]))
            for i in range(0, 200, 17):
                conn.sendall(b'a'*min(17, 200-i))
            conn.sendall(b'\x00\x00')
            cmd, _ = read_message(conn, MAGIC)
            assert cmd == b'version'
            if mode == 'wrong_magic':
                conn.sendall(message(bytes(4), 'version', peer_version())); return
            if mode == 'bad_checksum':
                frame = bytearray(message(MAGIC, 'version', peer_version())); frame[20] ^= 1
                conn.sendall(frame); return
            if mode == 'oversize':
                conn.sendall(MAGIC+b'version'.ljust(12,b'\0')+struct.pack('<I', 262145)+bytes(4)); return
            if mode == 'old_protocol':
                conn.sendall(message(MAGIC, 'version', peer_version(proto=170001))); return
            if mode == 'zero_height':
                conn.sendall(message(MAGIC, 'version', peer_version(height=0))); return
            if mode == 'agent_too_long':
                conn.sendall(message(MAGIC, 'version', peer_version(encoded_agent=b'\xfd\x01\x01'+b'a'*257))); return
            if mode == 'agent_noncanonical':
                conn.sendall(message(MAGIC, 'version', peer_version(encoded_agent=b'\xfd\x01\x00a'))); return
            # A premature addr must not be used, even if the remaining handshake succeeds.
            pre = message(MAGIC, 'addr', b'\x01'+struct.pack('<I', int(time.time()))+address('8.8.8.8',29333)) if mode == 'success' else b''
            fragmented(conn, pre + message(MAGIC, 'version', peer_version(agent=b'/abc\n"\xff/')))
            assert read_message(conn, MAGIC)[0] == b'verack'
            if mode == 'duplicate_version':
                conn.sendall(message(MAGIC, 'version', peer_version())); return
            conn.sendall(message(MAGIC, 'verack'))
            cmd, req = read_message(conn, MAGIC)
            expected = bytes.fromhex(CHECKPOINT)[::-1] if mode == 'default_checkpoint' else header_hash(HEADER)
            assert cmd == b'getheaders' and req == struct.pack('<i',170015)+b'\0'+expected
            assert read_message(conn, MAGIC)[0] == b'getaddr'
            if mode in ('no_header', 'default_checkpoint'): return
            if mode == 'wrong_header':
                bad=bytearray(HEADER); bad[4]^=1
                conn.sendall(message(MAGIC,'headers',b'\x01'+bad+b'\0')); return
            if mode == 'headers_count':
                conn.sendall(message(MAGIC,'headers',b'\x02')); return
            if mode == 'header_tx_count':
                conn.sendall(message(MAGIC,'headers',b'\x01'+HEADER+b'\x01')); return
            if mode == 'duplicate_verack':
                conn.sendall(message(MAGIC,'verack')); return
            conn.sendall(message(MAGIC,'headers',b'\x01'+HEADER+b'\0'))
            if mode == 'addr_count':
                conn.sendall(message(MAGIC,'addr',b'\xfd\xe9\x03')); return
            if mode == 'truncated_addr':
                conn.sendall(message(MAGIC,'addr',b'\x01'+bytes(7))); return
            if mode == 'inv_count':
                conn.sendall(message(MAGIC,'inv',b'\xfd\x89\x13')); return
            if mode == 'tx_inv':
                conn.sendall(message(MAGIC,'inv',b'\x01'+struct.pack('<I',1)+bytes(32))); return
            assert mode == 'success'
            conn.sendall(message(MAGIC,'ping',struct.pack('<Q',555)))
            assert read_message(conn,MAGIC)==(b'pong',struct.pack('<Q',555))
            conn.sendall(message(MAGIC,'addr',b'\x01'+struct.pack('<I',int(time.time()))+address(TARGET,29333)))
            # A legitimate EOF after a complete exchange is accepted.
    except Exception as e:
        errors.append(repr(e))


def run(mode):
    success = mode == 'success'
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener, socket.socket() as reserved:
        listener.bind(('127.0.0.1',0)); listener.listen(1); listener.settimeout(5)
        reserved.bind(('127.0.0.1',0)); dns_port=reserved.getsockname()[1]; reserved.close()
        args=[str(BIN),'--threads','1','--seednode',TARGET+':29333',
              '--proxyipv4','127.0.0.1:'+str(listener.getsockname()[1])]
        if mode != 'default_checkpoint': args += ['--knownblock',header_hash(HEADER)[::-1].hex()]
        if success:
            args += ['--host',HOST,'--ns',','.join(NS),'--mbox','hostmaster.example.com',
                     '--bind','127.0.0.1','--port',str(dns_port),'--dnsthreads','1',
                     '--zonefile','seed.zone','--zone-interval','10']
        else: args += ['--nodns']
        errors=[]
        thread=threading.Thread(target=mock,args=(listener,mode,errors),daemon=True); thread.start()
        logpath=pathlib.Path(tmp)/'log'
        with logpath.open('w') as log:
            proc=subprocess.Popen(args,cwd=tmp,stdout=log,stderr=subprocess.STDOUT)
            try:
                for _ in range(100):
                    output=logpath.read_text()
                    if 'PEER address=' in output: break
                    if proc.poll() is not None: raise AssertionError(output)
                    time.sleep(.05)
                else: raise AssertionError('no peer result: '+logpath.read_text())
                thread.join(5); assert not thread.is_alive() and not errors,(mode,errors,output)
                assert f'handshake={int(success)}' in output,(mode,output)
                if success:
                    # Wait for the worker's DB commit and one periodic zone update.
                    for _ in range(50):
                        try:
                            _, answers, _, _=dns_query(dns_port,'x9.'+HOST,tcp=True,records=True)
                            if answers: break
                        except OSError: pass
                        time.sleep(.05)
                    assert answers==[('x9.'+HOST,1,60,socket.inet_aton(TARGET))],answers
                    for _ in range(120):
                        zone=(pathlib.Path(tmp)/'seed.zone').read_text()
                        if 'x9 IN A '+TARGET in zone: break
                        time.sleep(.1)
                    else: raise AssertionError(zone)
                    assert 'serial=2' in zone and '8.8.8.8' not in zone,zone
                    import shutil
                    if shutil.which('named-checkzone'):
                        subprocess.run(['named-checkzone',HOST,str(pathlib.Path(tmp)/'seed.zone')],check=True,capture_output=True)
                else:
                    assert 'DNS listening' not in output
            finally:
                proc.terminate(); assert proc.wait(timeout=6)==0,logpath.read_text()
        dump=(pathlib.Path(tmp)/'dnsseed.dump').read_text().splitlines()
        if success:
            assert len(dump)==2 and dump[1].split()[1]=='1' and '/abc???/' in dump[1],dump
        else:
            assert all(row.split()[1]=='0' for row in dump[1:]),(mode,dump)
    return mode


if __name__=='__main__':
    cases=['success','proxy_reject','wrong_magic','bad_checksum','oversize','old_protocol','zero_height',
           'agent_too_long','agent_noncanonical','duplicate_version','duplicate_verack','no_header',
           'wrong_header','headers_count','header_tx_count','addr_count','truncated_addr','inv_count','tx_inv','default_checkpoint']
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for mode in pool.map(run,cases): print('PASS: P2P',mode)
    with tempfile.TemporaryDirectory() as tmp:
        for args in (['--unknown'], ['--knownblock','xyz'], ['--knownblock','0'*64],
                     ['--zonefile','seed.zone'], ['--zone-interval','9'], ['--zone-interval','999999'],
                     ['--port','0'], ['--threads','1x'], ['--filter','0xZZ'], ['--proxyipv4','invalid'],
                     ['--host','bad\nname','--ns','ns.example.com']):
            result=subprocess.run([str(BIN)]+args,cwd=tmp,capture_output=True,timeout=3)
            assert result.returncode==1,(args,result.stdout,result.stderr)
        assert not list(pathlib.Path(tmp).iterdir())
    print('PASS: invalid CLI/config fails closed without state changes')
