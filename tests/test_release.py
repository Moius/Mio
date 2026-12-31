import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch
from types import SimpleNamespace
from core import release, compose, sync, state
from test_installer import git


def item(ch,external=False):
    row=dict(image='example',image_id='sha256:'+ch*64,version='1',platform='linux/amd64',deployed_at=None)
    if external:
        row.update(source_tag='1',repo_digest='example@sha256:'+ch*64)
    return row


class Docker:
    def __init__(self):
        self.live=item('a')['image_id']
        self.commands=[]
        self.pins={}
        self.fail=None

    def __call__(self,cmd):
        self.commands.append(cmd)
        if cmd[:3]==['docker','image','tag']:
            self.pins[cmd[-1]]=cmd[-2]
        elif cmd[:3]==['docker','image','inspect']:
            return self.pins[cmd[-1]]+' linux/amd64'
        elif cmd[1]=='inspect':
            health='unhealthy' if self.live==self.fail else 'healthy'
            return self.live+' true '+health
        elif cmd[1]=='pull':
            self.pins[cmd[-1]]=cmd[-1].split('@')[1]
        elif 'ps' in cmd:
            return 'c'*64
        elif 'up' in cmd:
            override=state.read(Path(cmd[cmd.index('up')-1]))
            self.live=self.pins[override['services']['app']['image']]
        elif 'config' not in cmd:
            raise AssertionError(cmd)


class Scenario(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.rules=release.Records('app')
        self.base=dict(service='app',schema=1,current=item('a'),previous=None,event=release.event('baseline'))
        base=self.root/'base'
        base.write_text('fixture')
        base.chmod(0o600)
        self.docker=Docker()
        self.host=compose.Compose('demo','app',base,self.root/'override',20,self.docker)
        self.sent=[]
        self.job=release.Release(self.root,self.rules,self.host,lambda a,b:self.sent.append(b))
        self.job.initialize(self.base)

    def test_change_and_rollback(self):
        self.job.change(item('a'))
        self.assertFalse(self.sent)
        result=self.job.change(item('b'))
        self.assertEqual(result['schema'],2)
        self.assertEqual(self.docker.live,item('b')['image_id'])
        self.assertEqual(set(self.docker.pins.values()),{item(c)['image_id'] for c in 'ab'})
        self.job.change()
        self.assertEqual(self.docker.live,item('a')['image_id'])
        self.assertEqual(len(self.sent),2)
        for cmd in self.docker.commands:
            if 'up' in cmd:
                self.assertIn('--no-deps',cmd)
                self.assertEqual(cmd[-1],'app')
                self.assertEqual(cmd[cmd.index('--pull')+1],'never')

    def test_health_policy(self):
        def host(**kw):
            return compose.Compose('demo','app',self.root/'base',self.root/'override',20,
                                    self.docker,**kw)
        running=host(verification='running')
        seen=(self.docker.live,'true','none','a'*64)
        with patch.object(compose.Compose,'observed',return_value=seen):
            with self.assertRaisesRegex(ValueError,'health check required'):
                self.host.verify(item('a'))
            running.verify(item('a'))
            with self.assertRaisesRegex(ValueError,'probe failed'):
                host(verification='hook',probe=lambda target:False).verify(item('a'))
        with self.assertRaises(ValueError):
            host(verification='hook')
        self.docker.fail=self.docker.live
        with self.assertRaisesRegex(ValueError,'unhealthy'):
            running.verify(item('a'))

    def test_verification_hook_rollback(self):
        def call(kind,target):
            self.assertEqual(kind,'verify')
            if target['image_id']==item('b')['image_id']:
                raise ValueError('rejected')
        resource=dict(kind='compose',service='app',source='build',hooks={'verify':'check','build':'make'})
        bound=SimpleNamespace(resource=resource,call=call)
        self.job.host=compose.Compose.from_binding(bound,'demo',self.root/'base',
                                                  self.root/'override',20,self.docker)
        with self.assertRaisesRegex(ValueError,'rejected'):
            self.job.change(item('b'))
        self.assertEqual(self.docker.live,item('a')['image_id'])
        self.assertFalse(self.sent)

    def bind(self,resource):
        bound=SimpleNamespace(resource=resource,call=Mock())
        self.job.host=compose.Compose.from_binding(bound,'demo',self.root/'base',
                                                  self.root/'override',20,self.docker)
        return bound

    def test_automatic_policy(self):
        self.docker.commands.clear()
        resource=dict(kind='compose',service='app',source='registry',image='example',hooks={})
        for policy in (dict(confirmation=True),dict(automatic_rollback=False)):
            with self.assertRaisesRegex(ValueError,'standalone'):
                self.bind(dict(resource,policy=policy))
        with self.assertRaisesRegex(ValueError,'batch'):
            compose.Compose.from_binding(SimpleNamespace(resource=resource),'demo',
                self.root/'base',self.root/'override',20,self.docker,batch=True)
        self.assertFalse(self.docker.commands)
        bound=self.bind(dict(resource,policy=dict(stop_timeout=120),hooks={'preflight':'check'}))
        a,b=item('a',True),item('b',True)
        del a['source_tag']
        self.docker.pins[a['repo_digest']]=a['image_id']
        state.save(self.job.path,dict(self.job.state(),active=dict(self.base,current=a)))
        wrong=dict(b,image='other',repo_digest='other@sha256:'+'b'*64)
        for obj in (wrong,dict(wrong,image_id=a['image_id']),item('b')):
            with self.assertRaises(ValueError):
                self.job.host.pull(a,obj)
            with self.assertRaises(ValueError):
                self.job.change(obj)
            with self.assertRaises(ValueError):
                self.job.host.apply(obj)
        self.assertFalse(self.docker.commands)
        self.job.host.pull(a,b)
        bound.call.side_effect=ValueError('preflight failed')
        with self.assertRaisesRegex(ValueError,'preflight failed'):
            self.job.change(b)
        self.assertFalse(self.job.state()['inflight'])
        self.assertFalse((self.root/'override').exists())
        bound.call.side_effect=None
        self.job.change(b)
        self.job.change()
        self.assertEqual(self.docker.live,a['image_id'])
        starts=[c for c in self.docker.commands if 'up' in c]
        self.assertEqual([c[c.index('--timeout')+1] for c in starts],['120','120'])

    def test_build_rejects_registry(self):
        self.docker.commands.clear()
        self.bind(dict(kind='compose',service='app',source='build',hooks={'build':'make'}))
        with self.assertRaisesRegex(ValueError,'image source'):
            self.job.host.pull(item('a'),item('b',True))
        self.assertFalse(self.docker.commands)

    def test_variant(self):
        arm=dict(item('b'),platform='linux/arm/v7')
        self.host.run=Mock(side_effect=['',arm['image_id']+' linux/arm/v7'])
        self.host.pin(arm)
        self.assertIn('{{.Variant}}',self.host.run.call_args.args[0][-2])

    def test_digest(self):
        a,b=item('a'),item('b',True)
        self.host.pull(a,b)
        self.job.change(b)
        pull=next(i for i,c in enumerate(self.docker.commands) if c[1]=='pull')
        self.assertTrue(any(c[1:3]==['image','tag'] and c[-2]==a['image_id']
                            for c in self.docker.commands[:pull]))
        self.assertEqual(state.read(self.root/'override')['services']['app']['image'],b['repo_digest'])

    def test_wrong_digest(self):
        obj=item('b',True)
        self.docker.pins[obj['repo_digest']]=item('c')['image_id']
        with self.assertRaises(ValueError):
            self.job.change(obj)
        self.assertFalse(self.job.state()['inflight'])

    def test_restore(self):
        self.docker.fail=item('b')['image_id']
        with self.assertRaisesRegex(ValueError,'unhealthy'):
            self.job.change(item('b'))
        self.assertEqual(self.docker.live,item('a')['image_id'])
        self.assertIsNone(self.job.state()['inflight'])
        self.assertFalse(self.sent)

    def interrupt(self):
        run=self.host.apply
        def cut(target):
            run(target)
            raise SystemExit
        with patch.object(self.host,'apply',cut), self.assertRaises(SystemExit):
            self.job.change(item('b'))
        self.assertTrue(self.job.state()['inflight'])

    def test_recover(self):
        self.interrupt()
        self.job.recover()
        self.assertEqual(self.docker.live,item('a')['image_id'])
        self.assertFalse(self.sent)

    def test_unrelated_instance(self):
        self.interrupt()
        self.docker.live=item('c')['image_id']
        with self.assertRaisesRegex(ValueError,'unrelated'):
            self.job.recover()
        self.assertTrue(self.job.state()['inflight'])

    def test_no_compensation_for_sync(self):
        def fail(*args):
            raise OSError
        with patch.object(self.job,'submit',fail):
            with self.assertRaises(release.DeliveryPending):
                self.job.change(item('b'))
            self.assertEqual(self.docker.live,item('b')['image_id'])
            with self.assertRaisesRegex(ValueError,'finish'):
                self.job.change()
        self.job.deliver()
        self.job.deliver()
        self.assertEqual(len(self.sent),1)

    def test_wrong_schema(self):
        for v in (0,True,3):
            with self.assertRaises(ValueError):
                self.rules.validate(dict(self.base,schema=v))

    def test_corrupt_rollback(self):
        one=self.rules.next(self.base,item('b'))
        two=self.rules.next(one)
        two['current']['image_id']=item('c')['image_id']
        with self.assertRaises(ValueError):
            self.rules.change(one,two)

    def seed(self):
        folder=self.root/'remote'
        folder.mkdir(mode=0o700)
        git(folder,'init','--bare','--object-format=sha256')
        remote=sync.Git(folder,'main','records','Test','test@example.invalid')
        blob=remote.git('hash-object','-w','--stdin',body=state.encode(self.base)).decode()
        remote.git('update-index','--add','--cacheinfo','100644',blob,'records/app.json')
        remote.git('update-index','--add','--cacheinfo','100644',blob,'other.json')
        tree=remote.git('write-tree').decode()
        commit=remote.git('commit-tree',tree,'-m','start').decode()
        remote.git('update-ref',remote.ref,commit)
        pending=self.root/'pending'
        pending.mkdir(mode=0o700)
        self.q=sync.Queue(pending,self.rules)
        self.q.initialize(self.base,remote)
        self.remote=remote

    def test_order_and_scope(self):
        self.seed()
        one=self.rules.next(self.base,item('b'))
        two=self.rules.next(one,item('c'))
        self.q.submit(self.base,one)
        self.q.submit(self.base,one)
        self.q.submit(one,two)
        self.assertEqual(self.q.flush(self.remote),two)
        self.assertEqual(self.remote.get('app')[0],two)
        self.assertEqual(self.remote.git('rev-list','--count',self.remote.ref),b'3')
        self.assertEqual(state.decode(self.remote.git('show',self.remote.ref+':other.json')),self.base)
        self.assertFalse(self.q.load()['pending'])

    def test_lost_reply(self):
        self.seed()
        real=self.remote.put
        def fail(*args):
            real(*args)
            raise TimeoutError
        self.job.submit=lambda a,b:self.q.deliver(self.remote,a,b)
        with patch.object(self.remote,'put',fail),self.assertRaises(release.DeliveryPending):
            self.job.change(item('b'))
        self.assertEqual(len(self.q.load()['pending']),1)
        self.job.deliver()
        self.assertFalse(self.q.load()['pending'])
        self.assertEqual(self.remote.git('rev-list','--count',self.remote.ref),b'2')
        self.assertEqual(self.docker.live,item('b')['image_id'])

    def test_conflict(self):
        self.seed()
        other=self.rules.next(self.base,item('c'))
        pin=self.remote.get('app')[1]
        self.remote.put('app',pin,other)
        self.q.submit(self.base,self.rules.next(self.base,item('b')))
        with self.assertRaisesRegex(ValueError,'conflict'):
            self.q.flush(self.remote)
        with self.assertRaisesRegex(ValueError,'stale'):
            self.remote.put('app',pin,self.base)
        self.assertEqual(len(self.q.load()['pending']),1)
        self.assertEqual(self.remote.get('app')[0],other)

    def test_bad_readback(self):
        self.seed()
        self.q.submit(self.base,self.rules.next(self.base,item('b')))
        with patch.object(self.remote,'put',return_value='f'*64),self.assertRaisesRegex(ValueError,'readback'):
            self.q.flush(self.remote)
        self.assertTrue(self.q.load()['pending'])

    def test_registration(self):
        self.seed()
        q=sync.Queue(self.q.folder,release.Records('second'))
        base=dict(self.base,service='second')
        with self.assertRaises(ValueError):
            q.initialize(base,self.remote)
        q.initialize(base,self.remote,register=True)
        self.assertEqual(self.remote.get('second')[0],base)
        with self.assertRaises(ValueError):
            self.remote.put('second',None,base)
