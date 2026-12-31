"""Offline Docker repository and storage preflight for an explicit target tree."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import gzip
from pathlib import Path
import re
import subprocess as sp
import tempfile
import tomllib

from .contracts import relative
from .sources import sha
from .state import decode, require

ORIGIN = "https://download.docker.com/linux/debian"
KEY = "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570"
SIGNER = "9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
PACKAGES = ("docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin")
SUITES = {"12":"bookworm", "13":"trixie"}
ARCH = {"x86_64":"amd64", "aarch64":"arm64", "armv7l":"armhf", "s390x":"s390x", "ppc64le":"ppc64el"}
RING = "etc/apt/keyrings/docker.asc"
SOURCE = "etc/apt/sources.list.d/docker.sources"


def target(root, key):
    path = root / relative(key)
    require(root.is_absolute() and root != Path('/') and root.is_dir()
            and path.resolve() == path, 'indirect target')
    return path


def verify(key, release, suite, arch):
    require(sha(key) == KEY and 0 < len(release) <= 4 << 20, 'key or index rejected')
    with tempfile.TemporaryDirectory() as d:
        folder = Path(d)
        (folder/'InRelease').write_bytes(release)
        env = dict(PATH='/usr/bin:/bin', HOME=d, GNUPGHOME=d, LC_ALL='C')
        def run(*cmd, data=b''):
            p = sp.run(cmd, input=data, capture_output=True, env=env, cwd=d, timeout=15)
            require(p.returncode == 0, 'repository signature')
            return p.stdout
        (folder/'key.gpg').write_bytes(run('gpg','--no-options','--batch','--dearmor',data=key))
        status = run('gpgv','--keyring',str(folder/'key.gpg'),'--status-fd','1',
                     '--output','metadata','InRelease')
        signatures = [x.split()[-1] for x in status.decode().splitlines()
                      if x.startswith('[GNUPG:] VALIDSIG ')]
        require(signatures == [SIGNER], 'unexpected signer')
        raw = (folder/'metadata').read_text()
    def header(name):
        values = re.findall('^'+name+r': (.+)$',raw,re.M)
        require(len(values)==1, 'repository metadata')
        return values[0]
    age = (datetime.now(timezone.utc)-parsedate_to_datetime(header('Date'))).total_seconds()
    require(-600 <= age <= 45*86400, 'refresh repository index')
    require(header('Origin')=='Docker' and header('Suite')==suite and
            arch in header('Architectures').split() and 'stable' in header('Components').split(),
            'repository mismatch')
    section = raw.split('\nSHA256:\n',1)[-1]
    matches = re.findall(r'^ ([a-f0-9]{64}) +([0-9]+) stable/binary-'+arch+
                         r'/Packages\.gz$',section,re.M)
    require(section!=raw and len(matches)==1, 'missing package index')
    return matches[0]


def packages(root):
    path=target(root,'var/lib/dpkg/status')
    if not path.exists():
        return set()
    result=set()
    for block in path.read_text().split('\n\n'):
        if 'Status: install ok installed' in block or 'Status: hold ok installed' in block:
            result.add(re.search(r'^Package: (\S+)$',block,re.M)[1])
    return result


def layout(facts, dpkg):
    require(facts['os']['ID']=='debian' and facts['os']['VERSION_ID'] in SUITES,
            'unsupported system')
    require(ARCH.get(facts['architecture'])==dpkg and dpkg in ARCH.values(),'architecture mismatch')
    suite=SUITES[facts['os']['VERSION_ID']]
    source=(f'Types: deb\nURIs: {ORIGIN}\nSuites: {suite}\nComponents: stable\n'
            f'Architectures: {dpkg}\nSigned-By: /{RING}\n')
    return suite,source.encode()


def repository(root, facts, inputs):
    suite,source = layout(facts, inputs['architecture'])
    key,release=inputs['key'],inputs['release']
    digest,size=verify(key,release,suite,inputs['architecture'])
    index=inputs['packages']
    require(len(index)==int(size) and sha(index)==digest,'package index mismatch')
    names=set(re.findall(r'^Package: (\S+)$',gzip.decompress(index).decode(),re.M))
    require(names.issuperset(PACKAGES),'missing packages')
    files={RING:key,SOURCE:source}
    for path,body in files.items():
        dest=target(root,path)
        require(not dest.exists() or dest.read_bytes()==body,'conflicting APT configuration')
    folder=target(root,'etc/apt/sources.list.d')
    for f in [target(root,'etc/apt/sources.list'),*folder.glob('*.list'),*folder.glob('*.sources')]:
        if f.exists() and f!=root/SOURCE:
            require(f.resolve()==f and 'download.docker.com' not in f.read_text(),'duplicate source')
    conflicts={'containerd','runc','docker.io','docker-compose','docker-doc','podman-docker','docker-compose-v2'}
    require(not conflicts.intersection(packages(root).union(inputs['installed'])), 'conflicting packages')
    for unit in ('docker','containerd'):
        path=target(root,'etc/systemd/system/'+unit+'.service')
        overrides=target(root,'etc/systemd/system/'+unit+'.service.d')
        require(not path.exists() and not list(overrides.glob('*.conf')),'review runtime overrides')
    daemon=target(root,'etc/docker/daemon.json')
    config=target(root,'etc/containerd/config.toml')
    settings=decode(daemon.read_bytes()) if daemon.exists() else {}
    runtime=tomllib.loads(config.read_text()) if config.exists() else {}
    require(not runtime.get('imports') and not settings.get('containerd'),'review external runtime')
    paths=[settings.get('data-root','/var/lib/docker'),runtime.get('root','/var/lib/containerd')]
    require(paths==inputs['roots'],'unexpected data directory')
    dirs=[]
    for path in paths:
        require(path.startswith('/'),'absolute data path')
        folder=target(root,path[1:])
        require(not folder.exists() or folder.is_dir() and not any(folder.iterdir()),
                'existing data requires separate migration')
        dirs.append(folder)
    a,b=dirs
    require(a!=b and a not in b.parents and b not in a.parents,'overlapping storage')
    return files,dict(suite=suite,architecture=inputs['architecture'],roots=paths,
                      packages=list(PACKAGES),index=sha(release))
