import os
from pathlib import Path
import subprocess as sp
import tempfile
import unittest
from unittest.mock import patch

from core import contracts, installer as inst, state
from core.sources import Source
from test_contracts import SITE, RES, MON

URL = 'https://example.org/group/framework.git'


def git(repo, *args):
    env = dict(PATH=os.environ['PATH'], HOME='/nonexistent', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_CONFIG_NOSYSTEM='1', GIT_ALLOW_PROTOCOL='', LC_ALL='C')
    return sp.check_output(['git','-C',repo,'-c','user.name=Test',
             '-c','user.email=test@example.invalid','-c','core.hooksPath=/dev/null',*args],
             env=env,umask=0o077,stderr=sp.PIPE).decode().strip()


def commit(repo):
    git(repo,'add','.')
    git(repo,'commit','-qm','fixture')
    return git(repo,'rev-parse','HEAD')


def pin(repo, version):
    return f'''schema = 1
[framework]
repository = "{URL}"
version = "{version}"
object_format = "sha256"
commit = "{git(repo,'rev-parse','HEAD')}"
tree = "{git(repo,'rev-parse','HEAD^{tree}')}"
[compatibility]
config = 1
hook = 1
receipt = 1
state = 1
[runtime]
python_minimum = "3.12"
python_series = "3.14"
'''


class Pair(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.lib, self.dep, self.out = (self.root/n for n in ('lib','dep','dst'))
        self.out.mkdir(mode=0o700)
        self.live = self.out/'slots'
        for repo in [self.lib,self.dep]:
            repo.mkdir(mode=0o700)
            git(repo,'init','-q','--object-format=sha256')
        self.tpl = self.lib/'identity'
        self.tpl.write_text('$site $framework $deployment')
        (self.lib/'install.toml').write_text('schema=1\n[files]\n"core/id"={source="identity",mode="0600",template=true}\n')
        self.rules = self.dep/'install.toml'
        self.rules.write_text('schema=1\n[files]\n"assets/data"={source="value",mode="0600"}\n')
        self.cfg = self.dep/'targets/demo'
        self.cfg.mkdir(parents=True)
        for key, raw in zip(inst.SITE,[SITE,RES,MON]):
            (self.cfg/key).write_bytes(raw)
        self.lock = self.dep/'framework.lock'
        self.release('1')

    def release(self, n):
        self.tpl.write_text('release '+n+' $site $framework $deployment')
        self.lib_id = commit(self.lib)
        git(self.lib,'tag','v1.0.'+n)
        self.lock.write_text(pin(self.lib,'v1.0.'+n))
        (self.dep/'value').write_text('asset '+n)
        self.dep_id = commit(self.dep)

    def plan(self):
        return inst.plan(self.lib,self.dep,self.dep_id,'demo',URL)

    def two(self):
        self.first = self.plan()
        inst.change(self.out,self.first)
        self.release('2')
        self.second = self.plan()
        inst.change(self.out,self.second)

    def test_existing_docker(self):
        from core import stage1,stage2
        stage=stage2.Stage(self.out)
        site=self.cfg/'site.toml'
        reuse=b'\n[host]\nreuse_docker=true\n'
        facts=dict(tools=dict(git='ok',python='ok'),mounts={},interfaces={},
                   os=dict(ID='debian',VERSION_ID='11'),docker_state='active',
                   docker='1.0',compose='2.0')
        def prepare(**args):
            plan=stage1.preview('expand',stage1.inputs(self.cfg),facts)
            return stage.prepare(self.plan(),plan,facts,self.root,**args)
        for cfg in (SITE+reuse,SITE.replace(b'docker=false',b'docker=true')+reuse.replace(b'true',b'1')):
            site.write_bytes(cfg)
            with self.assertRaises(ValueError):
                stage1.preview('expand',stage1.inputs(self.cfg),facts)
        enabled=SITE.replace(b'docker=false',b'docker=true')
        site.write_bytes(enabled)
        self.release('2')
        with self.assertRaisesRegex(ValueError,'preflight missing'):
            prepare()
        site.write_bytes(enabled+reuse)
        self.release('3')
        plan=stage1.preview('expand',stage1.inputs(self.cfg),facts)
        self.assertIn('reuse-running-docker',plan['steps'])
        with patch.object(stage2.debian,'repository',side_effect=AssertionError), \
             patch.object(stage2,'inventory',return_value=dict(python=dict(archive='a'*64))), \
             patch.object(stage2.infra.Tool,'verify'):
            for args in (dict(apt={}),dict(target=self.root)):
                with self.assertRaisesRegex(ValueError,'conflicting Docker'):
                    prepare(**args)
            for key in ('docker','compose','docker_state'):
                with patch.dict(facts,{key:None}),self.assertRaisesRegex(ValueError,'running Docker'):
                    prepare()
            generation=prepare()
            self.assertEqual(stage.status()['effective'],'prepare')
            self.assertEqual(stage.inspect()['repository'],dict(mode='existing',docker='1.0',compose='2.0'))
            self.assertFalse((stage.versions/generation/'image/etc/apt').exists())

    def test_staged_handoff(self):
        from core import stage1,stage2
        stage=stage2.Stage(self.out)
        facts=dict(tools=dict(git='ok',python='ok'),mounts={},interfaces={})
        plan=stage1.preview('restore',stage1.inputs(self.cfg),facts)
        def prepare(**options):
            return stage.prepare(self.plan(),plan,facts,self.root,**options)
        def interrupt(point):
            if point=='before-select':
                raise SystemExit
        pins=dict(python=dict(archive='a'*64))
        with patch.object(stage2,'inventory',return_value=pins), \
             patch.object(stage2.infra.Tool,'verify'),patch.object(stage2.infra.Tool,'install') as install:
            first=prepare()
            self.release('2')
            with self.assertRaises(SystemExit):
                prepare(inject=interrupt)
            self.assertEqual(stage.status()['selection']['id'],first)
            second=prepare()
            nonce=stage.selection()['nonce']
            ticket='takeover '+second+' '+nonce
            with self.assertRaisesRegex(ValueError,'handoff denied'):
                stage.takeover(ticket,old_stopped=False,ready=lambda _:True)
            stage.takeover(ticket,old_stopped=True,ready=lambda _:True)
            self.assertEqual(stage.status()['effective'],'active')
            packages=[('restic',self.lock,'1.0.0',stage2.infra.digest(self.lock))]
            with self.assertRaisesRegex(ValueError,'not quiescent'):
                prepare(packages=packages)
            with self.assertRaisesRegex(ValueError,'blocked'):
                stage.rollback()
            stage.stop('stopped '+second)
            with state.exclusive(self.out),self.assertRaises(BlockingIOError):
                prepare(packages=packages)
            with self.assertRaisesRegex(ValueError,'receipt'):
                prepare(packages=packages,source=self.lock)
            install.assert_not_called()
            self.assertEqual(stage.rollback(),first)
            self.assertEqual(stage.status()['effective'],'prepare')
            prepare(packages=packages)
            install.assert_called_once_with(*packages[0][1:])

    def test_revision_and_rollback(self):
        self.two()
        self.assertEqual(inst.change(self.out,self.second),'unchanged')
        self.assertEqual(inst.change(self.out),'restored')
        self.assertEqual(inst.inspect(self.live),dict(current=self.first[0],previous=self.second[0]))
        self.assertEqual((self.live/'current/assets/data').read_text(),'asset 1')
        self.assertEqual((self.live/'current/core/id').read_bytes(), self.first[1]['core/id'])
        inst.change(self.out)
        inst.verify(self.live/'current',self.second[0])

    def test_clean_tree(self):
        inst.change(self.out,self.plan())
        self.rules.write_text('schema=1\n[files]\n')
        self.dep_id = commit(self.dep)
        inst.change(self.out,self.plan())
        self.assertFalse((self.live/'current/assets/data').exists())
        self.assertTrue((self.live/'previous/assets/data').exists())

    def test_immutable(self):
        expected = self.plan()
        self.tpl.write_text('modified')
        self.lock.unlink()
        self.assertEqual(self.plan(),expected)

    def test_wrong_repository(self):
        with self.assertRaisesRegex(ValueError,'repository'):
            inst.plan(self.lib,self.dep,self.dep_id,'demo',URL+'x')

    def test_sha1(self):
        repo = self.root/'unsupported'
        repo.mkdir(mode=0o700)
        git(repo,'init','-q','--object-format=sha1')
        with self.assertRaisesRegex(ValueError,'SHA-256'):
            Source(repo,'0'*64)

    def test_managed_git(self):
        import shutil
        from core.sync import Git
        binary=shutil.which('git')
        bare=self.root/'bare'
        bare.mkdir(mode=0o700)
        git(bare,'init','--bare','--object-format=sha256')
        for cls,args in [(Git,(bare,'main','records','T','t@example.org')),(Source,(self.lib,self.lib_id))]:
            with patch.dict(os.environ,PATH=''):
                with self.assertRaisesRegex(ValueError,'Git'):
                    cls(*args)
                for bad in ['git',str(self.tpl),self.root]:
                    with self.assertRaisesRegex(ValueError,'Git'):
                        cls(*args,binary=bad)
                obj=cls(*args,binary=Path(binary))
                self.assertEqual(obj.git('rev-parse','--show-object-format'),b'sha256')
                with self.assertRaises(ValueError):
                    obj.git('ls-remote',bare.as_uri())

    def test_bad_lock(self):
        raw = self.lock.read_text()
        for a,b in [('sha256','sha1'),(self.lib_id,'aa'),('hook = 1','hook = true'),
                    ('config = 1','config = 2'), ('v1.0.1','main'),('3.12','3.11'),
                    ('example.org','user@example.org')]:
            with self.subTest(field=a), self.assertRaises(ValueError):
                contracts.lock(raw.replace(a,b).encode())

    def test_wrong_tree(self):
        self.lock.write_text(self.lock.read_text().replace(git(self.lib,'rev-parse','HEAD^{tree}'),'f'*64))
        self.dep_id = commit(self.dep)
        with self.assertRaisesRegex(ValueError,'lock drift'):
            self.plan()

    def test_moved_version(self):
        self.tpl.write_text('replacement')
        commit(self.lib)
        git(self.lib,'tag','-f','v1.0.1')
        with self.assertRaisesRegex(ValueError,'lock drift'):
            self.plan()

    def test_invalid_targets(self):
        rules = self.rules.read_text()
        for dest in ['core/new', 'site/other', 'assets/../escape','/absolute','assets//dup']:
            self.rules.write_text(rules.replace('assets/data',dest))
            self.dep_id = commit(self.dep)
            with self.assertRaises(ValueError):
                self.plan()

    def test_template(self):
        self.tpl.write_text('${unknown}')
        commit(self.lib)
        git(self.lib,'tag','v1.2.3')
        self.lock.write_text(pin(self.lib,'v1.2.3'))
        self.dep_id = commit(self.dep)
        with self.assertRaisesRegex(ValueError,'template'):
            self.plan()

    def test_git_link(self):
        path = self.dep/'value'
        path.unlink()
        path.symlink_to('framework.lock')
        self.dep_id = commit(self.dep)
        with self.assertRaises(ValueError):
            self.plan()

    def test_drift(self):
        self.two()
        current = self.live/'current'
        dest = current/'assets/data'
        for operation, undo in [
            (lambda:dest.chmod(0o644), lambda:dest.chmod(0o600)),
            (lambda:os.link(dest,self.root/'extra'),lambda:(self.root/'extra').unlink()),
            (lambda:(current/'tmp').touch(),lambda:(current/'tmp').unlink()),
            (lambda:(current/'tmp').symlink_to('missing'),lambda:(current/'tmp').unlink()),
            (lambda:dest.write_text('bad'),lambda:dest.write_text('asset 2'))]:
            operation()
            with self.assertRaises(ValueError):
                inst.change(self.out)
            undo()
        inst.verify(current,self.second[0])
        (self.live/'previous/assets/data').write_text('damaged')
        with self.assertRaises(ValueError):
            inst.change(self.out)

    def test_unfinished(self):
        self.two()
        folder = self.out/'pending'
        folder.mkdir(mode=0o700)
        for obj in [dict(pending=[{}]),dict(inflight='x'),dict(delivery=True),dict(schema=3)]:
            state.save(folder/'record.json',obj)
            with self.assertRaises(ValueError):
                inst.change(self.out)
        state.save(folder/'record.json',dict(confirmed={'schema':2},pending=[]))
        with self.assertRaisesRegex(ValueError,'incompatible'):
            inst.guard(self.out,1)
        self.assertEqual(inst.change(self.out),'restored')

    def test_interruption(self):
        self.two()
        self.release('3')
        with patch.object(inst,'exchange',side_effect=OSError('before switch')):
            with self.assertRaises(OSError):
                inst.change(self.out,self.plan())
        self.assertEqual(inst.inspect(self.live)['current'],self.second[0])
        original = inst.inspect
        def fail_activated(folder):
            found = original(folder)
            if folder == self.live and found['current']['sources']['deployment']['commit']==self.dep_id:
                raise ValueError('injected')
            return found
        with patch.object(inst,'inspect',fail_activated):
            with self.assertRaisesRegex(ValueError,'injected'):
                inst.change(self.out,self.plan())
        self.assertEqual(original(self.live),dict(current=self.second[0],previous=self.first[0]))

    def test_lock(self):
        with state.exclusive(self.out), self.assertRaises(BlockingIOError):
            inst.change(self.out,self.plan())

    def test_no_previous(self):
        inst.change(self.out,self.plan())
        with self.assertRaisesRegex(ValueError,'no verified'):
            inst.change(self.out)

    def test_unsafe_root(self):
        link = self.root/'link'
        link.symlink_to(self.out)
        with self.assertRaises(ValueError):
            inst.change(link,self.plan())
        self.assertFalse(self.live.exists())

    def test_incompatible_rollback(self):
        older = self.plan()
        older[0]['max_record_schema'] = 1
        inst.change(self.out, older)
        self.release('2')
        current = self.plan()
        inst.change(self.out,current)
        for group in ('runtime','pending'):
            path = self.out/group
            path.mkdir(mode=0o700)
            state.save(path/'state.json',{'nested':[{'schema':2}]})
            with self.assertRaisesRegex(ValueError,'incompatible'):
                inst.change(self.out)
            inst.verify(self.live/'current',current[0])
            (path/'state.json').unlink()

    def test_process_exit(self):
        self.two()
        self.release('3')
        candidate = self.plan()
        original = inst.exchange
        for after in (False,True):
            def stop(a,b):
                if after:
                    original(a,b)
                os._exit(70)
            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(inst,'exchange',stop):
                        inst.change(self.out,candidate)
                finally:
                    os._exit(71)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),70)
            self.assertEqual(inst.inspect(self.live),dict(
                current=candidate[0] if after else self.second[0],
                previous=self.second[0] if after else self.first[0]))
        self.assertEqual(inst.change(self.out),'restored')
        inst.verify(self.live/'current',self.second[0])

    def test_wrong_site(self):
        candidate = self.plan()
        inst.change(self.out,candidate)
        candidate[0]['site'] = 'another'
        with self.assertRaisesRegex(ValueError,'site'):
            inst.change(self.out,candidate)

    def test_delivery_scope(self):
        self.two()
        folder=self.out/'runtime'/'metrics'
        folder.parent.mkdir(mode=0o700)
        folder.mkdir(mode=0o700)
        state.save(folder/'state.json',dict(delivery={'last':23},history=[{'pending':3}]))
        self.assertEqual(inst.change(self.out),'restored')
        state.save(folder/'state.json',dict(active={'schema':2},delivery={'schema':1},inflight=None))
        with self.assertRaisesRegex(ValueError,'unfinished'):
            inst.change(self.out)

    def test_framework_status(self):
        from core.infra import framework
        self.two()
        self.assertEqual(framework(self.out,self.second[0]),dict(self.second[0]['sources']['framework'],version='v1.0.2'))
        with self.assertRaises(ValueError):
            framework(self.out,self.second[0],rollback=True)
        self.assertEqual(framework(self.out,rollback=True),dict(self.first[0]['sources']['framework'],version='v1.0.1'))
