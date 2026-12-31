"""One ordered queue per resource. Retry lost replies without rewriting history."""
import os
from pathlib import Path
import subprocess as sp
import tempfile

from .sources import git_binary
from .contracts import fields, name, oid, relative
from .state import decode, encode, exclusive, read, require, save, trusted


class Queue:
    def __init__(self, folder, records):
        self.rules=records
        self.key=records.resource
        self.folder=folder
        trusted(folder,True)
        self.path=folder/(self.key+'.json')

    def initialize(self, record, remote, *, register=False):
        with exclusive(self.folder):
            self.rules.validate(record)
            require(not os.path.lexists(self.path),'already registered')
            last=None
            try:
                data,_=remote.get(self.key)
            except FileNotFoundError:
                require(register and record['previous'] is None and
                        record['event']['action']=='baseline','registration denied')
                last=oid(remote.put(self.key,None,record))
                data,_=remote.get(self.key)
            require(encode(data)==encode(record),'unconfirmed baseline')
            save(self.path,dict(confirmed=record,pending=[],last_write=last))

    def load(self):
        doc=read(self.path)
        fields(doc,'confirmed pending last_write')
        base=doc['confirmed']
        self.rules.validate(base)
        require(type(doc['pending']) is list,'invalid queue')
        if doc['last_write'] is not None:
            oid(doc['last_write'])
        for item in doc['pending']:
            self.rules.change(base,item)
            base=item
        return doc

    def submit(self,before,after):
        with exclusive(self.folder):
            self.rules.change(before,after)
            doc=self.load()
            tail=(doc['pending'] or [doc['confirmed']])[-1]
            if encode(tail)!=encode(after):
                require(encode(tail)==encode(before),'local conflict')
                doc['pending'].append(after)
                save(self.path,doc)

    def flush(self,remote):
        with exclusive(self.folder):
            doc=self.load()
            while doc['pending']:
                target=doc['pending'][0]
                current,token=remote.get(self.key)
                if encode(current)!=encode(target):
                    require(encode(current)==encode(doc['confirmed']),'remote conflict')
                    last=remote.put(self.key,token,target)
                    oid(last)
                    current,_=remote.get(self.key)
                    require(encode(current)==encode(target),'readback mismatch')
                else:
                    last=None
                doc['last_write']=last
                doc['confirmed']=doc['pending'].pop(0)
                save(self.path,doc)
            return doc['confirmed']

    def deliver(self,remote,before,after):
        self.submit(before,after)
        self.flush(remote)
        require(encode(remote.get(self.key)[0])==encode(after),'remote conflict')


class Git:
    """Compare and swap a single tracked JSON file in a local bare SHA-256 repository."""
    def __init__(self, folder, branch, directory, author, email, *, binary=None):
        self.path=folder.resolve(strict=True)
        trusted(self.path,True)
        self.ref='refs/heads/'+relative(branch)
        self.directory=relative(directory)
        self.binary=git_binary(binary)
        self.env=dict(PATH='/usr/bin:/bin',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null',
                      GIT_NO_LAZY_FETCH='1',GIT_ALLOW_PROTOCOL='',GIT_TERMINAL_PROMPT='0',
                      GIT_AUTHOR_NAME=author,GIT_COMMITTER_NAME=author,
                      GIT_AUTHOR_EMAIL=email,GIT_COMMITTER_EMAIL=email)
        self.git('check-ref-format',self.ref)
        require(self.git('rev-parse','--is-bare-repository')==b'true' and
                self.git('rev-parse','--show-object-format')==b'sha256','invalid repository')

    def git(self,*args,body=None,**env):
        proc=sp.run([self.binary,'--no-replace-objects','-c','core.hooksPath=/dev/null',*args],
                    cwd=self.path,input=body,env=self.env|env,capture_output=True,timeout=60)
        require(proc.returncode==0,'Git operation failed')
        return proc.stdout.strip()

    def get(self,key):
        head=oid(self.git('rev-parse','--verify',self.ref).decode())
        dest=self.directory+'/'+name(key)+'.json'
        row=self.git('ls-tree',head,'--',dest)
        if not row:
            raise FileNotFoundError(key)
        require(row.startswith(b'100644 blob '),'missing regular state file')
        return decode(self.git('show',head+':'+dest)),head

    def put(self,key,token,target):
        dest=self.directory+'/'+name(key)+'.json'
        if token is None:
            token=oid(self.git('rev-parse','--verify',self.ref).decode())
            require(target['event']['action']=='baseline' and target['previous'] is None
                    and not self.git('ls-tree',token,'--',dest),'already exists')
        else:
            require(self.get(key)[1]==oid(token),'stale head')
        blob=self.git('hash-object','-w','--stdin',body=encode(target)).decode()
        with tempfile.TemporaryDirectory() as tmp:
            env=dict(GIT_INDEX_FILE=str(Path(tmp)/'index'))
            self.git('read-tree',token,**env)
            self.git('update-index','--add','--cacheinfo','100644',blob,dest,**env)
            tree=self.git('write-tree',**env).decode()
        new=oid(self.git('commit-tree',tree,'-p',token,'-m','Update '+key).decode())
        self.git('update-ref',self.ref,new,token)
        return new
