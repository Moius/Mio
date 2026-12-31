from pathlib import Path
import gzip
import tempfile
import unittest
from unittest.mock import patch
from core import debian, layout, stage2, state
from core.sources import sha


class Setup(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.facts=dict(os=dict(ID='debian',VERSION_ID='12'),architecture='x86_64')
        data=gzip.compress(''.join(f'Package: {p}\n' for p in debian.PACKAGES).encode())
        self.inputs=dict(architecture='amd64',installed=[],key=b'',release=b'',
                         roots=['/data/a','/data/b'],packages=data)
        self.spec=dict(label='demo',account='reader',tasks=[dict(id='first',hook='a')],
                       writers=dict(job=dict(hook='a',interval=120)))

    def put(self,key,data):
        dest=self.root/key
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(data)

    def verify(self):
        data=self.inputs['packages']
        with patch.object(debian,'verify',return_value=(sha(data),len(data))):
            return debian.repository(self.root,self.facts,self.inputs)

    def test_dotted_layout(self):
        def render(part):
            prefix=Path('/opt')/part
            return layout.render(self.spec,prefix,'a'*64,prefix/'bin/python3.14')
        self.assertTrue(render('review.test'))
        for part in ('.review','review.test/.hidden'):
            with self.assertRaises(ValueError):
                render(part)

    def test_suites(self):
        for version,suite in debian.SUITES.items():
            self.facts['os']['VERSION_ID']=version
            self.assertIn('Suites: '+suite,debian.layout(self.facts,'amd64')[1].decode())
        self.facts['os']['VERSION_ID']='11'
        with self.assertRaises(ValueError):
            debian.layout(self.facts,'amd64')

    def test_architecture(self):
        with self.assertRaises(ValueError):
            debian.layout(self.facts,'arm64')

    def test_key(self):
        with self.assertRaises(ValueError):
            debian.verify(b'x',b'y','bookworm','amd64')

    def test_storage(self):
        with self.assertRaises(ValueError):
            self.verify()
        self.put('etc/docker/daemon.json','{"data-root":"/data/a"}')
        self.put('etc/containerd/config.toml','root="/data/b"')
        files,_=self.verify()
        self.assertIn('Signed-By: /'+debian.RING,files[debian.SOURCE].decode())
        self.put('data/b/block','occupied')
        with self.assertRaises(ValueError):
            self.verify()

    def test_overlap(self):
        self.put('etc/docker/daemon.json','{"data-root":"/data/a"}')
        self.put('etc/containerd/config.toml','root="/data/a/b"')
        self.inputs['roots'][1]='/data/a/b'
        with self.assertRaisesRegex(ValueError,'overlap'):
            self.verify()

    def test_conflict(self):
        self.put('var/lib/dpkg/status','Package: containerd\nStatus: install ok installed\n')
        with self.assertRaisesRegex(ValueError,'conflict'):
            self.verify()

    def test_symlink(self):
        (self.root/'etc').symlink_to(self.root)
        with self.assertRaisesRegex(ValueError,'indirect'):
            self.verify()

    def test_duplicate(self):
        self.put('etc/apt/sources.list.d/more.list',debian.ORIGIN)
        with self.assertRaisesRegex(ValueError,'duplicate'):
            self.verify()

    def test_render(self):
        prefix=Path('/opt/review.test')
        files=layout.render(self.spec,prefix,'a'*64,prefix/'python')
        for path,(_,body) in files.items():
            if path.endswith(('.timer','.service')):
                self.assertIn(b'ConditionPathExists=',body)
        self.assertIn(b'run job',files['etc/systemd/system/demo-job.service'][1])
        self.assertEqual(files['usr/bin/demo'][0],0o755)

    def test_monitor_interval(self):
        self.spec['writers']['job']['interval']='monitor'
        with self.assertRaisesRegex(ValueError,'monitor disabled'):
            layout.validate(self.spec,dict(a=dict(kind='action')))
        layout.validate(self.spec,dict(a=dict(kind='action')),monitor_interval=90)
        prefix=Path('/opt/review.test')
        files=layout.render(self.spec,prefix,'a'*64,prefix/'python')
        self.assertIn(b'OnUnitInactiveSec=90',files['etc/systemd/system/demo-job.timer'][1])

    def test_diagnostics(self):
        import runpy
        import sys
        with patch.object(sys,'path',sys.path.copy()):
            cli=runpy.run_path(str(Path(__file__).resolve().parents[1]/'bootstrap/stage2.py'))
        explain=cli['diagnostic']
        self.assertEqual(explain(ValueError('not quiescent')),'not quiescent')
        for error in [ValueError('hidden value'),OSError('hidden path')]:
            self.assertNotIn('hidden',explain(error))

    def test_bindings(self):
        hooks={'a':dict(kind='action')}
        layout.validate(self.spec,hooks)
        for changes in (dict(account='root'),dict(label='x\n'),dict(tasks=self.spec['tasks']*2),
                        dict(writers={'first':dict(hook='a')})):
            with self.assertRaises(ValueError):
                layout.validate(self.spec|changes,hooks)

    def test_writer_groups(self):
        from types import SimpleNamespace
        stage=stage2.Stage(self.root)
        generation='a'*64
        grant=dict(id=generation,build='b'*64)
        state.save(stage.index,dict(grant,mode='active'))
        state.save(stage.grants/generation,grant)
        writers=self.spec['writers']
        writers.update(other=dict(hook='a'),observer=dict(hook='a',lock_group='observe'))
        layout.validate(self.spec,dict(a=dict(kind='action')))
        local=SimpleNamespace(resources=dict(rollout=self.spec))
        def execute(_,hook,key,context):
            if key=='job':
                for action in ('job','other'):
                    with self.assertRaises(BlockingIOError):
                        stage.run(generation,action)
                with self.assertRaises(BlockingIOError):
                    stage.stop('stopped '+generation)
                return stage.run(generation,'observer')
            return key
        with patch.object(stage,'inspect'),patch.object(stage,'local',return_value=local), \
             patch.object(stage2,'private',execute):
            self.assertEqual(stage.run(generation,'job'),'observer')
            with state.exclusive(self.root),self.assertRaises(BlockingIOError):
                stage.run(generation,'observer')
        stage.stop('stopped '+generation)
        with self.assertRaisesRegex(ValueError,'not active'):
            stage.run(generation,'job')

    def test_default_deny(self):
        stage=stage2.Stage(self.root)
        with self.assertRaises(ValueError):
            stage.run('a'*64,'job')
        state.save(stage.index,dict(mode='active',id='b'*64,build='c'*64))
        with self.assertRaises(FileNotFoundError):
            stage.run('b'*64,'job')

    def test_no_root(self):
        with self.assertRaises(ValueError):
            stage2.Stage(Path('/'))
