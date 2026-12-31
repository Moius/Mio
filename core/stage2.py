"""One private prefix, immutable prepared generations and a revocable local grant."""
from dataclasses import dataclass
from pathlib import Path
import os
import secrets
import shutil
import stat
import tempfile
from . import debian, installer, infra, layout, stage1
from .bindings import Local
from .contracts import config, oid, relative
from .sources import sha
from .state import encode, exclusive, lock, read, require, save, syncdir, trusted


def tools(base,packages=()):
    seen=set()
    for key,archive,version,digest in packages:
        require(key in ('restic','rclone') and key not in seen,'unexpected package')
        seen.add(key)
        require(infra.digest(Path(archive))==oid(digest),'bad package digest')
    for key,archive,version,digest in packages:
        infra.Tool(base,key).install(archive,version,digest)


def inventory(base,backup):
    result={}
    for key in ('git','python')+(('restic','rclone') if backup else ()):
        require((base/key/'active.json').is_file(),'missing tool')
        result[key]=infra.Tool(base,key).status()['current']
    return result


def write_image(folder,files):
    folder.mkdir(mode=0o755)
    for key,(mode,body) in files.items():
        path=folder/relative(key)
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as f:
            f.write(body)
            f.flush()
            os.fchmod(f.fileno(),mode)
            os.fsync(f.fileno())
    for path in [folder,*folder.rglob('*')]:
        if path.is_dir():
            path.chmod(0o755)
            syncdir(path)


def interpreter(image,label,source):
    # A reader cannot traverse the private installation. Export only this verified tree.
    dest=image/'usr/lib'/label/'python'
    shutil.copytree(source,dest)
    require(infra.tree(source)==infra.tree(dest),'runtime copy')
    for file in [dest,*dest.rglob('*')]:
        file.chmod(0o755 if file.is_dir() or file.stat().st_mode & 0o100 else 0o644)
    for parent in dest.parents:
        if parent==image:
            break
        parent.chmod(0o755)
    binary=dest/'bin/python3'
    if not binary.exists():
        (dest/'bin/python3.14').rename(binary)
    require(binary.is_file() and os.access(binary,os.X_OK),'reader runtime')


def private(local,ref,key,context,*,artifact=False):
    require(local.resources['hooks'][ref]['kind']=='action','action required')
    with tempfile.TemporaryDirectory(dir=local.work) as d:
        path=Path(d)
        receipt=local.invoke(ref,key,context,path)
        item=path/relative(receipt['evidence'])
        require(item.resolve()==item and 0<trusted(item).st_size<=1048576,'invalid evidence')
        if artifact:
            return item.read_bytes()
        doc=read(item)
        require(doc.get('verified') is True and doc==dict(**context,resource=key,verified=True),'unverified action')
        return sha(encode(doc))


@dataclass(frozen=True)
class Preparation:
    rollout: dict | None
    tasks: list[dict]
    receipt: str | None
    repository: dict | None
    files: dict[str,tuple[int,bytes]]
    backup: bool


class Stage:
    def __init__(self,root):
        require(root.is_absolute() and root!=Path('/') and root.resolve()==root and
                stat.S_IMODE(trusted(root,True).st_mode)==0o700,'unsafe prefix')
        self.root=root
        self.index=root/'selection.json'
        self.versions=root/'versions'
        self.grants=root/'grants'
        for folder in (self.versions,self.grants):
            folder.mkdir(mode=0o700,exist_ok=True)
            trusted(folder,True)

    def selection(self):
        return read(self.index) if self.index.exists() else {}

    def inspect(self,record=None,*,deep=True):
        row=self.selection() if record is None else record
        folder=self.versions/oid(row['id'])
        trusted(folder,True)
        doc=read(folder/'build.json')
        require(sha(encode(doc))==row['build'] and doc['id']==row['id'],'wrong generation')
        manifest=installer.inspect(folder/'pair/slots')['current']
        require(sha(encode(manifest))==doc['pair'],'pair changed')
        if deep:
            require(infra.tree(folder/'image')==doc['image'],'image drift')
            for key,item in doc['tools'].items():
                infra.Tool(Path(doc['base']),key).verify(item)
        return doc

    def status(self):
        row=self.selection()
        doc=self.inspect(row)
        marker=self.grants/row['id']
        active=row['mode']=='active'
        granted=active and marker.exists() and read(marker)==dict(id=row['id'],build=row['build'])
        effective='active' if granted else 'blocked' if active or row['running'] else 'prepare'
        return dict(build=doc,selection=row,effective=effective)

    def _preflight(self,prior,pair,plan,facts,target,apt,source) -> Preparation:
        require(not any(self.grants.iterdir()) and (not prior or
                prior['mode']=='prepare' and not prior['running']),'not quiescent')
        if prior:
            require(self.inspect()['site']==plan['site'],'wrong site')
        data=pair[1]
        settings={k:data['site/'+k] for k in installer.SITE}
        stage1.preview('resume',settings,facts,prior=plan)
        site,res,_=config(*(settings[k] for k in installer.SITE))
        require(all(d['field'] in ('docker','compose','restic','rclone') for d in plan['differences']),
                'unresolved host differences')
        spec=res.get('rollout')
        tasks=spec['tasks'] if spec and plan['mode']=='restore' else []
        require(bool(tasks)==(source is not None),'supply one reviewed recovery receipt')
        if tasks:
            require(source.resolve()==source and 0<trusted(source).st_size<=1048576,'invalid receipt')
            source_id=sha(source.read_bytes())
        else:
            source_id=None
        repo=None
        files={}
        if site.get('host',{}).get('reuse_docker'):
            require(target is None and apt is None,'conflicting Docker setup')
            require(facts.get('docker_state')=='active' and facts.get('docker')
                    and facts.get('compose'),'running Docker and Compose required')
            repo=dict(mode='existing',docker=facts['docker'],compose=facts['compose'])
        elif site['features']['docker']:
            require(target and apt,'container preflight missing')
            sources,repo=debian.repository(target,facts,apt)
            files.update({k:(0o644,v) for k,v in sources.items()})
        needs_backup=site['features']['backup'] or plan['mode']=='restore'
        return Preparation(spec,tasks,source_id,repo,files,needs_backup)

    def prepare(self,pair,plan,facts,base,*,target=None,apt=None,source=None,packages=(),inject=lambda _:None):
        with exclusive(self.root):
            prior=self.selection()
            request=self._preflight(prior,pair,plan,facts,target,apt,source)
            spec,files=request.rollout,request.files
            require(not packages or request.backup,'unexpected package')
            identifier=secrets.token_hex(32)
            with tempfile.TemporaryDirectory(dir=self.versions) as d:
                temp=Path(d)
                prefix=temp/'pair'
                prefix.mkdir(mode=0o700)
                installer.change(prefix,pair)
                inject('pair')
                # Tool versions are independently managed. Never select one before
                # validating the request under the same lock as the generation.
                tools(base,packages)
                pins=inventory(base,request.backup)
                runtime=base/'python'/pins['python']['archive']
                local=Local(prefix/'slots/current',temp)
                if spec:
                    reader=None
                    if 'reader' in spec:
                        item=spec['reader']
                        reader=private(local,item['export'],item['id'],dict(phase='export'),artifact=True)
                    files.update(layout.render(spec,self.root,identifier,runtime/'bin/python3.14',reader))
                write_image(temp/'image',files)
                if spec and 'reader' in spec:
                    interpreter(temp/'image',spec['label'],runtime)
                inject('image')
                doc=dict(id=identifier,site=plan['site'],environment=plan['environment'],
                         plan=sha(encode(plan)),pair=sha(encode(pair[0])),tools=pins,base=str(base),
                         repository=request.repository,image=infra.tree(temp/'image'),
                         tasks=request.tasks,source=request.receipt)
                save(temp/'build.json',doc)
                temp.rename(self.versions/identifier)
                syncdir(self.versions)
            row=dict(nonce=secrets.token_hex(16),id=identifier,build=sha(encode(doc)),mode='prepare',done={},running=None,
                     previous={k:prior[k] for k in ('id','build','done')} if prior else None)
            self.inspect(row)
            inject('before-select')
            save(self.index,row)
            inject('selected')
            return identifier

    def rollback(self):
        with exclusive(self.root):
            row=self.selection()
            require(row['mode']=='prepare' and not row['running'] and row['previous']
                    and not any(self.grants.iterdir()),'rollback blocked')
            prior=row['previous']
            self.inspect(prior)
            save(self.index,dict(prior,nonce=secrets.token_hex(16),mode='prepare',running=None,previous=None))
            return prior['id']

    def local(self,row):
        return Local(self.versions/row['id']/'pair/slots/current',self.root)

    def recover(self,task,confirmation,source):
        with exclusive(self.root):
            row=self.selection()
            doc=self.inspect(row,deep=False)
            require(row['mode']=='prepare' and not row['running'] and not any(self.grants.iterdir())
                    and confirmation=='restore '+row['id']+' '+task,'confirmation required')
            remaining=[r for r in doc['tasks'] if r['id'] not in row['done']]
            require(remaining and task==remaining[0]['id'],'out of order')
            require(source.resolve()==source and 0<trusted(source).st_size<=1048576 and
                    sha(source.read_bytes())==doc['source'],'changed recovery receipt')
            self.inspect(row)
            row['running']=task
            save(self.index,row)
            row['done'][task]=private(self.local(row),remaining[0]['hook'],task,
                                      dict(phase='restore',generation=row['id'],source=doc['source']))
            row['running']=None
            save(self.index,row)

    def reconcile(self,confirmation):
        with exclusive(self.root):
            row=self.selection()
            require(row['mode']=='prepare' and row['running'] and
                    confirmation=='verified-discard '+row['id']+' '+row['running'],'review staging first')
            row['running']=None
            save(self.index,row)

    def takeover(self,confirmation,*,old_stopped,ready,inject=lambda _:None):
        with exclusive(self.root):
            row=self.selection()
            doc=self.inspect(row,deep=False)
            require(row['mode']=='prepare' and not row['running'] and
                    not any(self.grants.iterdir()) and old_stopped is True and
                    confirmation=='takeover '+row['id']+' '+row['nonce'] and
                    set(row['done'])=={t['id'] for t in doc['tasks']},'handoff denied')
            self.inspect(row)
            require(ready(doc) is True,'readiness check failed')
            row['mode']='active'
            save(self.index,row)
            inject('before-grant')
            save(self.grants/row['id'],dict(id=row['id'],build=row['build']))

    def stop(self,confirmation):
        with exclusive(self.root):
            row=self.selection()
            require(confirmation=='stopped '+row['id'] and row['mode']=='active','stop consumers first')
            (self.grants/row['id']).unlink(missing_ok=True)
            syncdir(self.grants)
            row['nonce']=secrets.token_hex(16)
            row['mode']='prepare'
            save(self.index,row)

    def run(self,generation,action):
        # Deployment changes still need exclusive access for the entire hook lifetime.
        with lock(self.root,shared=True):
            row=self.selection()
            require(row.get('mode')=='active' and row['id']==generation and
                    read(self.grants/generation)==dict(id=generation,build=row['build']),'not active')
            self.inspect(row,deep=False)
            local=self.local(row)
            item=local.resources['rollout']['writers'][action]
            group=item.get('lock_group','default')
            with lock(self.root,filename='.writer-'+group+'.lock'):
                return private(local,item['hook'],action,dict(phase='run',generation=generation))
