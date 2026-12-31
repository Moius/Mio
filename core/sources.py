"""Read selected immutable objects from two local repositories. Never fetch."""
import hashlib
import io
import os
import shutil
from pathlib import Path
import subprocess
import tarfile

from .contracts import oid, relative
from .state import LIMIT, require, trusted


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def git_binary(binary=None):
    value = shutil.which('git') if binary is None else binary
    require(isinstance(value, (str, Path)) and Path(value).is_absolute()
            and Path(value).is_file() and os.access(value, os.X_OK),
            'absolute executable Git binary required')
    return str(value)


class Source:
    def __init__(self, path, commit, *, binary=None):
        self.path = Path(path).resolve(strict=True)
        trusted(self.path, True)
        trusted(self.path / '.git', True)
        self.binary = git_binary(binary)
        self.commit = oid(commit)
        require(self.git('rev-parse', '--show-object-format') == b'sha256', 'expected SHA-256')
        require(self.git('rev-parse', '--verify', commit+'^{commit}').decode() == commit,
                'wrong revision')
        self.tree = self.git('rev-parse', commit+'^{tree}').decode()
        self.objects = {}
        for row in self.git('ls-tree', '-rz', commit).split(b'\0'):
            if row:
                info, key = row.split(b'\t', 1)
                self.objects[key.decode()] = info.split()

    def git(self, *args):
        env = dict(PATH='/usr/bin:/bin', HOME='/nonexistent', GIT_CONFIG_NOSYSTEM='1',
                   GIT_CONFIG_GLOBAL='/dev/null', GIT_OPTIONAL_LOCKS='0', GIT_ALLOW_PROTOCOL='',
                   GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', GIT_LITERAL_PATHSPECS='1')
        p = subprocess.run([self.binary, '--no-replace-objects', '-c', 'core.hooksPath=/dev/null',
                            '-C', self.path, *args], env=env,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        require(p.returncode == 0, 'local Git operation failed')
        return p.stdout if args[0] != 'rev-parse' else p.stdout.strip()

    def check_version(self, fw):
        ref = 'refs/tags/' + fw['version'] + '^{commit}'
        require(self.commit == fw['commit'] and self.tree == fw['tree']
                and self.git('rev-parse', '--verify', ref).decode() == self.commit, 'lock drift')

    def archive(self, paths):
        names = {relative(p) for p in paths}
        require(names and names <= self.objects.keys(), 'missing archive input')
        data = {}
        raw = self.git('archive', '--format=tar', self.commit, '--', *sorted(names))
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
            require(tar.pax_headers.get('comment') == self.commit, 'archive revision')
            for item in tar:
                if item.isdir():
                    continue
                key = item.name
                require(item.isfile() and item.size <= LIMIT and key in names and key not in data,
                        'archive member')
                mode, kind, expected = self.objects[key]
                body = tar.extractfile(item).read()
                require(mode in (b'100644', b'100755') and kind == b'blob'
                        and sha(b'blob '+str(len(body)).encode()+b'\0'+body) == expected.decode(),
                        'archive blob mismatch')
                data[key] = body
        require(data.keys() == names, 'incomplete archive')
        return data
