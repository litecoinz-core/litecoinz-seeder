#!/usr/bin/env python3
"""Test the optional BIND handoff without a privileged or running BIND server."""
import importlib.util
import os
import pathlib
import subprocess
import tempfile
import time

spec=importlib.util.spec_from_file_location('publish',pathlib.Path(__file__).parents[1]/'contrib/dnssec/publish-zone.py')
pub=importlib.util.module_from_spec(spec); spec.loader.exec_module(pub)
ZONE='dnsseed.litecoinz.org'
DATA=b'''; litecoinz-seeder serial=1
$ORIGIN dnsseed.litecoinz.org.
$TTL 60
@ 3600 IN SOA ns-seeder1.litecoinz.org. hostmaster.litecoinz.org. ( 1 3600 600 86400 60 )
@ 3600 IN NS ns-seeder1.litecoinz.org.
@ 3600 IN NS ns-seeder2.litecoinz.org.
@ IN A 51.195.103.81
x9 IN A 51.195.103.81
x9 IN AAAA 2001:4860:4860::8888
x400 IN TXT "no eligible peers"
'''
assert pub.validate(DATA,ZONE)==1
for data in (DATA+b'$INCLUDE /etc/passwd\n', DATA.replace(b'51.195.103.81',b'127.0.0.1'),
             DATA.replace(b'1 3600 600',b'2 3600 600'),DATA.replace(b'$ORIGIN dnsseed.',b'$ORIGIN other.'),
             DATA+b'@ IN TXT "extra"\n',DATA.replace(b'IN AAAA',b'IN A')):
    try: pub.validate(data,ZONE); raise AssertionError('invalid zone accepted')
    except ValueError: pass
with tempfile.TemporaryDirectory() as tmp:
    source=pathlib.Path(tmp)/'export.zone'; dest=pathlib.Path(tmp)/'bind.zone'
    source.write_bytes(DATA)
    calls=[]
    def run(args,**kwargs):
        calls.append(args)
    assert pub.publish(source,dest,ZONE,300,run)==(1,True)
    assert dest.read_bytes()==DATA and len(calls)==2
    assert pub.publish(source,dest,ZONE,300,run)==(1,False) and len(calls)==2
    source.write_bytes(DATA.replace(b'serial=1',b'serial=2').replace(b'( 1 3600',b'( 2 3600'))
    def fail_reload(args,**kwargs):
        if args[0]=='rndc': raise subprocess.CalledProcessError(1,args)
    try: pub.publish(source,dest,ZONE,300,fail_reload); raise AssertionError('reload failure accepted')
    except subprocess.CalledProcessError: pass
    assert pub.publish(source,dest,ZONE,300,run)==(2,True)
    os.utime(source,(time.time()-400,time.time()-400))
    try: pub.publish(source,dest,ZONE,300,run); raise AssertionError('stale export accepted')
    except ValueError: pass
    source.unlink(); source.symlink_to(dest)
    try: pub.publish(source,dest,ZONE,300,run); raise AssertionError('symlink accepted')
    except OSError: pass
print('PASS: BIND handoff grammar, atomic publish, retry, stale and symlink rejection (mock rndc)')
