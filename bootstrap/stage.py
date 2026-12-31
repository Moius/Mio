"""One offline or HTTPS acquisition. No retained remote or password helper."""
import os
from pathlib import Path
import subprocess as sp
import sys

from core.contracts import lock, matches, oid, relative
from core.infra import Tool
from core.sources import Source
from core.state import require, save

ASK = """#!/bin/sh
set -eu
case "$1" in
 Username*) printf 'Login: ' >/dev/tty; IFS= read -r value </dev/tty ;;
 Password*)
    old=$(stty -g </dev/tty)
    trap 'stty "$old" </dev/tty' EXIT
    trap 'exit 1' HUP TERM INT
    stty -echo </dev/tty
    printf 'Temporary credential: ' >/dev/tty
    IFS= read -r value </dev/tty
    printf '\\n' >/dev/tty ;;
 *) exit 2 ;;
esac
printf '%s\\n' "$value"
"""


def main(tmp, private, revision, branch, allowed, bundle=None):
    oid(revision)
    relative(branch)
    root = tmp/'ready'
    root.mkdir(mode=0o700)
    packages = (tmp/'bootstrap.lock').read_text().splitlines()
    for tool,row in zip(('python','git'),packages):
        checksum,filename,version = row.split()
        binary = Tool(root,tool).install(tmp/filename,version,checksum)
    os.environ['PATH'] = str(binary.parent)+os.pathsep+os.environ['PATH']
    helper = tmp/'prompt'
    helper.write_text(ASK)
    helper.chmod(0o700)

    def checkout(folder, origin, ref, expected, prompt=False):
        online = not Path(origin).is_absolute()
        if online:
            matches(origin,r'https://[A-Za-z0-9.-]+(?::[0-9]+)?/[a-zA-Z0-9_./-]+[.]git')
            relative(origin.split('/',3)[3])
        else:
            require(Path(origin).is_file(), 'missing bundle')
        env = dict(PATH=os.environ['PATH'], HOME=str(tmp), LC_ALL='C',
                   GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_NOSYSTEM='1',
                   GIT_EXEC_PATH=str(binary.parent.parent/'libexec/git-core'),
                   GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='https' if online else 'file')
        if online and 'SSL_CERT_FILE' in os.environ:
            env['GIT_SSL_CAINFO'] = os.environ['SSL_CERT_FILE']
        if online and prompt:
            env['GIT_ASKPASS'] = str(helper)
        def git(*args):
            proc = sp.run([binary,'--no-replace-objects','-c','core.hooksPath=/dev/null',
                           '-c','credential.helper=','-c','http.followRedirects=false',
                           '-c','fetch.fsckObjects=true',*args],cwd=folder,env=env,
                          stdin=sp.DEVNULL, capture_output=True, timeout=600)
            require(proc.returncode==0,'Git '+args[0]+' failed')
            return proc.stdout.strip().decode()
        folder.mkdir(mode=0o700)
        git('init','-q','--object-format=sha256','--template=')
        git('check-ref-format',ref)
        if not online:
            git('bundle','verify',origin)
        depth = ['--depth=1'] if online else []
        git('fetch','--no-tags','--no-recurse-submodules','--no-write-fetch-head',
            *depth,origin,ref+':'+ref)
        require(git('rev-parse','--verify',ref+'^{commit}')==expected,'unexpected revision')
        git('fsck','--strict','--no-dangling')
        git('checkout','-q','--detach',expected)
        return Source(folder,expected)

    dep = checkout(root/'deployment',private,'refs/heads/'+branch,revision,True)
    fw = lock(dep.archive(['framework.lock'])['framework.lock'])
    require(fw['repository']==allowed,'framework not allowed')
    if bundle:
        require(Path(bundle).is_absolute(),'expected local bundle')
    elif Path(private).is_absolute():
        raise ValueError('offline mode requires both bundles')
    lib = checkout(root/'framework',bundle or allowed,'refs/tags/'+fw['version'],fw['commit'])
    lib.check_version(fw)
    helper.unlink()
    save(root/'acquired.json',{k:dict(commit=s.commit,tree=s.tree)
         for k,s in [('framework',lib),('deployment',dep)]})

if __name__ == '__main__':
    try:
        main(Path(sys.argv[1]),*sys.argv[2:])
    except Exception as e:
        sys.exit('Acquisition stopped: '+(str(e) if type(e) is ValueError else type(e).__name__))
