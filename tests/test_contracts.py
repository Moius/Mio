import json
import os
from pathlib import Path
import pwd
import tempfile
import unittest
from unittest.mock import patch
from datetime import datetime, timezone

from core import contracts as c, hooks, state, schedule
from core.sources import sha

SITE = b'''schema=1
[site]
id="demo"
timezone="UTC"
[paths]
data="/srv/demo"
config="/etc/demo"
state="/var/lib/demo"
[features]
docker=false
monitor=false
backup=false
telegram=false
sync=false
'''
RES = b'schema=1\n[resources]\n[hooks]\n'
MON = b'schema=1\n[monitor]\ninterval_seconds=30\n[probes]\n'


def echo():
    return b'''#!/bin/sh
read -r line
id=$(printf %s "$line" | sed -n 's/.*"request_id": "\\([a-f0-9]*\\)".*/\\1/p')
printf '{"protocol":1,"request_id":"%s","status":"ok","result":{}}' "$id"
'''


class Config(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(c.config(SITE, RES, MON)[1]['resources'], {})

    def test_invalid(self):
        for bad in [SITE+b'password="a"',SITE.replace(b'false',b'1'), SITE.replace(b'/srv/', b'/../'),
                    SITE.replace(b'demo', b'../bad'), SITE.replace(b'schema=1',b'schema=true')]:
            with self.subTest(case=bad), self.assertRaises(ValueError):
                c.config(bad,RES,MON)

    def test_hook_binding(self):
        service = RES+b'''[hooks.h]
kind="action"
executable="hooks/a"
timeout_seconds=5
network=false
run_as="owner"
[resources.x]
kind="custom"
hooks={action="h"}
'''
        c.config(SITE,service,MON)
        for bad in (service.replace(b'"h"',b'"missing"'), service.replace(b'action"',b'probe"'),
                    service.replace(b'hooks/a',b'hooks/../a')):
            with self.assertRaises(ValueError):
                c.config(SITE,bad,MON)

    def test_probe(self):
        web = MON+b'[probes.sample]\nkind="https"\nurl="https://example.org/"\nexpected_status=200\n'
        with self.assertRaises(ValueError):
            c.config(SITE, RES, web)
        s = SITE.replace(b'monitor=false', b'monitor=true')
        c.config(s, RES, web)
        with self.assertRaises(ValueError):
            c.config(s,RES,web.replace(b'example.org',b'u:p@example.org'))

    def test_schedule(self):
        instant = datetime(2026,1,1,4,0,tzinfo=timezone.utc)
        self.assertEqual(schedule.weekly_slot(instant.timestamp(), timezone.utc, 3,
                         instant.time()),instant.date())
        self.assertTrue(schedule.due(None,0,60))
        self.assertFalse(schedule.due(1,2,60))

    def test_bad_json(self):
        for raw in [b'{"a":1,"a":2}',b'{"a":NaN}',b'{"a":1e9999}',b'[]',b'{}{}',b'invalid']:
            with self.assertRaises(ValueError):
                state.decode(raw)

    def test_receipt(self):
        def reply(result, **values):
            return state.encode(dict(protocol=1,request_id='x',result=result,status='ok')|values)
        hooks.receipt(reply(dict(directory='in',manifest='f',items=1,bytes=0)),'x','collect')
        hooks.receipt(reply(dict(state='critical',code='high',metrics={'a':3})),'x','probe')
        hooks.receipt(reply(dict(artifact=dict(kind='oci-image',image_id='sha256:'+'f'*64,
                                    platform='linux/amd64'),evidence=dict(sha256='a'*64))),'x','build')
        for raw, kind in [(reply({},status='blocked'),'action'),(reply({},status='error'),'verify'),
                          (reply({},protocol=True),'verify'),(reply({},request_id='y'),'action'),
                          (reply({}),'build'),(reply({}),'probe'),
                          (reply(dict(directory='../a',manifest='f',items=0,bytes=1)),'collect')]:
            with self.assertRaises(ValueError):
                hooks.receipt(raw,'x',kind)


class Runner(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.work = self.root/'job'
        self.work.mkdir(mode=0o700)
        self.file = self.root/'hooks/echo'
        self.file.parent.mkdir(mode=0o700)
        self.spec = dict(kind='action', executable='hooks/echo', network=True,
                         run_as=pwd.getpwuid(os.geteuid()).pw_name,timeout_seconds=2)

    def launch(self, body=None, digest=None):
        self.file.write_bytes(body or echo())
        self.file.chmod(0o700)
        return hooks.invoke(self.root,self.spec,digest or sha(self.file.read_bytes()),'x',self.work,{})

    def test_echo(self):
        self.assertEqual(self.launch()['status'],'ok')

    def test_principal(self):
        self.spec['run_as'] = 'another'
        with self.assertRaisesRegex(ValueError,'principal'):
            self.launch()

    def test_tamper(self):
        with self.assertRaisesRegex(ValueError,'unverified'):
            self.launch(digest='0'*64)

    def test_reject_failure(self):
        for line in ['exit 2','echo invalid','head -c 70000 /dev/zero']:
            with self.assertRaises(ValueError):
                self.launch(('#!/bin/sh\n'+line).encode())

    def test_timeout(self):
        self.spec['timeout_seconds'] = 1
        with self.assertRaises(TimeoutError):
            self.launch(b'#!/bin/sh\nsleep 30\n')

    def test_safe_operation_diagnostics(self):
        import runpy
        import sys
        from core.stage2 import Stage
        self.spec['timeout_seconds']=1
        def cli():
            args=['operate',str(self.root),'private','run','private']
            with patch.object(sys,'path',sys.path.copy()),patch.object(sys,'argv',args), \
                    self.assertRaises(SystemExit) as exc:
                runpy.run_module('core.operate',run_name='__main__')
            return str(exc.exception)
        for line,expected in [('sleep 30','hook execution timeout'),('exit 23','hook execution exit 23'),
                              ('echo private','hook receipt invalid'),('head -c 70000 /dev/zero','hook receipt invalid')]:
            with self.subTest(case=line),patch.object(Stage,'run',side_effect=lambda *_:
                    self.launch(('#!/bin/sh\necho private >&2\n'+line).encode())):
                self.assertEqual(cli(),expected)
        with patch.object(Stage,'run',side_effect=lambda *_:self.launch(echo().replace(b'"ok"',b'"blocked"'))):
            self.assertEqual(cli(),'hook receipt declined')
        for error in (ValueError('private'),hooks.HookFailure('hook execution exit 1 private')):
            with patch.object(Stage,'run',side_effect=error):
                self.assertEqual(cli(),'Operation denied or failed')

    def test_real_capacity(self):
        self.spec['network'] = False
        if hooks.available():
            body = echo().replace(b'read -r',b'test -d /sys && ! grep -qvE "^(Inter-| face| *lo:)" /proc/net/dev || exit 7\nread -r')
            self.assertEqual(self.launch(body)['status'],'ok')
        else:
            with self.assertRaisesRegex(ValueError,'unavailable'):
                self.launch()

    def test_no_fallback(self):
        self.spec['network'] = False
        with patch.object(hooks,'available',return_value=False), patch.object(hooks,'exchange') as call:
            with self.assertRaisesRegex(ValueError,'unavailable'):
                self.launch()
            call.assert_not_called()

    def test_prefix(self):
        self.spec['network'] = False
        def fake(cmd, work, data, timeout):
            self.assertEqual(cmd, ['/usr/bin/unshare','-n','--',str(self.file)])
            return state.encode(dict(protocol=1, request_id=json.loads(data)['request_id'],
                                     result={},status='ok'))
        with patch.object(hooks,'available',return_value=True), patch.object(hooks,'exchange',fake):
            self.launch()


class Build(unittest.TestCase):
    def setUp(self):
        from core import adapters
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        (root/'hooks').mkdir(mode=0o700)
        tool=root/'hooks'/'build'
        tool.write_text("""import json, sys, hashlib
from pathlib import Path
request=json.load(sys.stdin)
case=request['context']['case']
artifact=dict(kind='oci-image',image_id='sha256:'+'1'*64,platform='linux/amd64')
record=artifact.copy()
if case=='image':
    record['image_id']='sha256:'+'2'*64
if case=='platform':
    del record['platform']
raw=json.dumps(record).encode()
Path('reply.json').write_bytes(raw)
digest='0'*64 if case=='digest' else hashlib.sha256(raw).hexdigest()
print(json.dumps(dict(protocol=1,request_id=request['request_id'],status='ok',
                      result=dict(artifact=artifact,evidence=dict(sha256=digest)))))
""")
        tool.chmod(0o700)
        who=pwd.getpwuid(os.geteuid()).pw_name
        spec=dict(kind='build',interpreter='python',executable='hooks/build',
                  timeout_seconds=5,run_as=who,network=True)
        binding=object.__new__(adapters.Binding)
        binding.root=binding.work=root
        binding.specs={'build':spec}
        binding.key='demo'
        binding.manifest={'entries':{'hooks/build':{'sha256':sha(tool.read_bytes())}}}
        self.call=binding.call

    def test_build_hook(self):
        self.assertEqual(self.call('build',case='ok')['image_id'],'sha256:'+'1'*64)

    def test_reject_mismatch(self):
        for case in ('digest','image','platform'):
            with self.subTest(case=case),self.assertRaisesRegex(ValueError,'unverified build'):
                self.call('build',case=case)


class Policies(unittest.TestCase):
    def test_compose_policy(self):
        service=RES+b'''[resources.x]
kind="compose"
service="app"
source="registry"
image="app"
hooks={}
policy={verification="health"}
'''
        enabled=SITE.replace(b'docker=false',b'docker=true')
        c.config(enabled,service,MON)
        for value in (b'hook',b'unsafe'):
            with self.assertRaises(ValueError):
                c.config(enabled,service.replace(b'health',value),MON)

    def test_alias_contract(self):
        config=MON+b'[aliases]\n"signal.one"="first"\n'
        c.config(SITE,RES,config)
        for bad in [b'other="first"',b'other="bad.name"']:
            with self.assertRaises(ValueError):
                c.config(SITE,RES,config+bad)
