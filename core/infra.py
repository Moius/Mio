"""Install authenticated, relocatable tool archives under an owned prefix."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import tarfile
import tempfile

from .contracts import fields, lock, matches, oid
from .state import exclusive, read, require, save, syncdir, trusted

BIN = {'python':'bin/python3.14', 'git':'bin/git', 'restic':'restic', 'rclone':'rclone'}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def tree(folder):
    h = hashlib.sha256()
    trusted(folder, True)
    for path in sorted(folder.rglob('*')):
        st = trusted(path, path.is_dir())
        key = path.relative_to(folder).as_posix()
        value = '' if path.is_dir() else digest(path)
        h.update(f'{key}\0{st.st_mode:o}\0{value}\0'.encode())
    return h.hexdigest()


def probe(folder, tool, version):
    binary = folder / BIN[tool]
    trusted(binary)
    env = dict(PATH='/usr/bin:/bin', HOME='/nonexistent', LC_ALL='C',
               GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1', GIT_ALLOW_PROTOCOL='')
    def run(*args):
        return sp.check_output([binary,*args], stderr=sp.DEVNULL, env=env,
                               stdin=sp.DEVNULL, timeout=30, cwd='/').decode().strip()
    if tool == 'git':
        env['GIT_EXEC_PATH'] = str(folder/'libexec/git-core')
        trusted(Path(env['GIT_EXEC_PATH'])/'git-remote-https')
        with tempfile.TemporaryDirectory() as d:
            run('init','-q','--template=','--object-format=sha256',d)
            require(run('-C',d,'rev-parse','--show-object-format') == 'sha256','unsupported Git')
        actual = run('--version').split()[2]
    elif tool == 'python':
        for bundle in ('/etc/ssl/certs/ca-certificates.crt','/etc/pki/tls/certs/ca-bundle.crt'):
            if Path(bundle).is_file():
                env['SSL_CERT_FILE'] = bundle
                break
        actual = run('-IBS','-c','import ssl,tomllib,ctypes,hashlib,zoneinfo,platform; '
                     'assert ssl.create_default_context().get_ca_certs(); print(platform.python_version())')
        require(actual.startswith('3.14.'), 'wrong Python series')
    else:
        actual = run('version').split()[1].removeprefix('v')
    require(version.partition('+')[0] == actual, 'version mismatch')


class Tool:
    def __init__(self, base, tool):
        require(tool in BIN and base.is_absolute() and base.resolve(strict=True)==base,
                'invalid tool root')
        trusted(base, True)
        self.tool = tool
        self.root = base/tool
        self.root.mkdir(mode=0o700, exist_ok=True)
        trusted(self.root,True)
        self.index = self.root/'active.json'

    def verify(self, item):
        fields(item,'archive version tree')
        path = self.root/oid(item['archive'])
        require(tree(path)==oid(item['tree']), 'tool drift')
        probe(path,self.tool,item['version'])
        return path/BIN[self.tool]

    def status(self):
        slots = read(self.index)
        fields(slots,'current previous')
        self.verify(slots['current'])
        if slots['previous']:
            self.verify(slots['previous'])
        return slots

    def select(self, item, prior):
        path = self.verify(item)
        save(self.index,dict(current=item,previous=prior))
        return path

    def rollback(self):
        with exclusive(self.root):
            slots = read(self.index)
            require(slots['previous'], 'no previous version')
            prior = slots['current']
            try:
                self.verify(prior)
            except (OSError,ValueError,sp.SubprocessError):
                prior = None
            return self.select(slots['previous'],prior)

    def install(self, package, version, checksum):
        """Package input is a trusted local file with an independently pinned digest."""
        matches(version,r'[0-9]+\.[0-9]+\.[0-9]+(?:\+[0-9A-Za-z.-]+)?')
        with exclusive(self.root):
            old = self.status()['current'] if self.index.exists() else None
            dest = self.root/oid(checksum)
            with tempfile.TemporaryDirectory(dir=self.root) as d:
                copy = Path(d)/'archive'
                shutil.copyfile(package,copy)
                require(digest(copy)==checksum, 'bad package digest')
                if old and old['archive']==checksum:
                    require(old['version']==version, 'version drift')
                    return dest/BIN[self.tool]
                stage = Path(d)/'tree'
                stage.mkdir(mode=0o700)
                with tarfile.open(copy,'r:gz') as archive:
                    for part in archive:
                        require((part.isfile() or part.isdir()) and
                                all(x not in ('..','') for x in part.name.split('/')), 'unsafe archive')
                        archive.extract(part,stage,filter='data')
                for file in stage.rglob('*'):
                    file.chmod(0o700 if file.is_dir() or file.stat().st_mode & 0o100 else 0o600)
                item = dict(version=version,archive=checksum,tree=tree(stage))
                if not os.path.lexists(dest):
                    stage.rename(dest)
                    syncdir(self.root)
                return self.select(item,old)


def framework(prefix, expected=None, *, rollback=False):
    from . import installer
    if rollback:
        if expected is not None:
            installer.verify(prefix/'slots/previous',expected)
        installer.change(prefix)
    current = prefix/'slots/current'
    doc = installer.verify(current,expected)
    installer.inspect(prefix/'slots')
    version=lock((current/'site/framework.lock').read_bytes())['version']
    return dict(doc['sources']['framework'],version=version)
