"""One timer entry, one lease, immutable snapshot IDs and verified delivery receipts."""
from copy import deepcopy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile
from zoneinfo import ZoneInfo
from .hooks import stream
from .contracts import fields, integer, name, oid, relative
from . import ledger
from .state import exclusive, require, trusted


def policy(cfg, hooks):
    fields(cfg,'tasks stores retry_seconds cleanup weekday minute')
    integer(cfg['weekday'],0,6)
    integer(cfg['minute'],0,1439)
    require(type(cfg['cleanup']) is bool and type(cfg['retry_seconds']) is list,'maintenance')
    for delay in cfg['retry_seconds']:
        integer(delay,1,86400)
    require(type(cfg['tasks']) is dict and type(cfg['stores']) is dict,'backup tables')
    for key,limits in cfg['stores'].items():
        name(key)
        fields(limits,'','last daily weekly monthly yearly')
        require(limits,'empty retention')
        for n in limits.values():
            integer(n,1,10000)
    for task,spec in cfg['tasks'].items():
        name(task)
        fields(spec,'at hook destinations')
        integer(spec['at'],0,1439)
        stores=spec['destinations']
        require(type(stores) is list and len(stores)==len(set(stores))
                and set(stores)<=cfg['stores'].keys(),'destination')
        expected='collect' if stores else 'action'
        require(hooks[name(spec['hook'])]['kind']==expected,'task hook')
    require(set(cfg['stores'])=={k for task in cfg['tasks'].values()
                                 for k in task['destinations']},'unused store')


def discard(block):
    pass


class Restic:
    """An existing repository, pinned by its config ID. No init or unlock operation."""
    def __init__(self, binary, location, expected, password, *, transport=None, config=None, zone, timeout_seconds=21600):
        integer(timeout_seconds,1,7*86400)
        self.timeout=timeout_seconds
        self.binary=Path(binary)
        self.location=location
        self.expected=oid(expected)
        self.password=Path(password)
        self.config=Path(config) if config else None
        self.env=dict(HOME='/nonexistent',TZ=ZoneInfo(zone).key,PATH='/usr/bin:/bin',
                      RESTIC_PASSWORD_FILE=str(password),RCLONE_RETRIES='2')
        if transport:
            require(Path(transport).name=='rclone' and Path(transport).is_absolute(),'transport')
            self.env['PATH']=str(Path(transport).parent)+':'+self.env['PATH']
            self.env['RCLONE_CONFIG']=str(config)
        if location.startswith('rclone:'):
            require(transport and config and ':' in location[7:],'remote configuration')
        else:
            require(Path(location).is_absolute() and Path(location).resolve()==Path(location),'repository')
        require(self.binary.is_absolute(),'backup executable')

    def raw(self,*args,cwd='/',consume=None):
        for path in (self.password,self.config):
            if path:
                st=trusted(path)
                require(path.resolve()==path and st.st_size and not st.st_mode & 0o077,'credential file')
        out=bytearray()
        def collect(block):
            out.extend(block)
            if args[0]=='backup':
                # Progress lines precede a final summary. Keep only the tail.
                del out[:max(0,len(out)-(1<<20))]
            else:
                require(len(out)<=32<<20,'repository output limit')
        stream([self.binary,'--no-cache','-r',self.location,*args],cwd,self.env,
               sp.DEVNULL,self.timeout,consume if consume is not None else collect)
        return bytes(out)

    def identify(self):
        require(json.loads(self.raw('cat','config'))['id']==self.expected,'repository mismatch')

    def snapshots(self):
        self.identify()
        return json.loads(self.raw('snapshots','--json'))

    def verify(self,snap,proof):
        for item in [proof,*proof.get('samples',[])]:
            digest=hashlib.sha256()
            self.raw('dump',oid(snap),'/'+relative(item['path']),consume=digest.update)
            require(digest.hexdigest()==oid(item['digest']),'readback mismatch')

    def backup(self,host,key,source,proof):
        self.identify()
        out=self.raw('backup','--json','--host',name(host),'--tag',name(key),
                     '--group-by','host,tags','--one-file-system','.',cwd=source)
        last=json.loads(out.splitlines()[-1])
        require(last['message_type']=='summary','incomplete backup')
        snap=oid(last['snapshot_id'])
        self.verify(snap,proof)
        return snap

    def copy(self,origin,record):
        def existing():
            return [r for r in self.snapshots() if r.get('original')==record['id']]
        rows=existing()
        if not rows:
            origin.identify()
            require(origin.expected!=self.expected and origin.config in (None,self.config),'source')
            self.raw('copy','--from-repo',origin.location,'--from-password-file',
                     str(origin.password),oid(record['id']),consume=discard)
            rows=existing()
        require(len(rows)==1 and rows[0]['tags']==[record['task']]
                and rows[0]['hostname']==record['host'],'copy mismatch')
        snap=oid(rows[0]['id'])
        self.verify(snap,record['proof'])
        return snap

    def preview(self,host,key,limits):
        flags=[arg for kind,n in limits.items() for arg in ('--keep-'+kind,str(n))]
        groups=json.loads(self.raw('forget','--dry-run','--json','--host',host,'--tag',key,
                                   '--group-by','host,tags',*flags))
        require(len(groups)==1 and groups[0]['keep'],'empty retention set')
        return groups[0]


class Engine:
    """Collector and admission policy are supplied locally. No network calls from status."""
    def __init__(self, folder, host, zone, cfg, stores, collect, *, admit=None, evidence=None):
        trusted(folder,True)
        self.folder,self.host,self.zone=folder,name(host),ZoneInfo(zone)
        self.cfg,self.stores,self.collect=cfg,stores,collect
        self.evidence=evidence
        self.admit=admit or (lambda *args:True)
        self.file=folder/'schedule.json'
        require(set(stores)==set(cfg['stores']) and
                len({s.expected for s in stores.values()})==len(stores),'unbound repository')

    def status(self) -> ledger.Schedule:
        bindings={k:v.expected for k,v in self.stores.items()}
        state=ledger.load(self.file) if self.file.exists() else dict(schema=1,host=self.host,repositories=bindings,
                points=[],faults={},slots={},retry={},running=None)
        require(state['host']==self.host and state['repositories']==bindings,'repository drift')
        return state

    def _save(self):
        ledger.commit(self.file,self.s)

    def _attempt(self,key,now,fn,force=False):
        retry=self.s['retry'].get(key,{})
        if not force and now<retry.get('next',0):
            return
        self.s['running']=key
        self._save()
        try:
            fn()
        except Exception as exc:
            self.s['faults'][key]=type(exc).__name__
            n=retry.get('attempt',0)
            delays=self.cfg['retry_seconds']
            self.s['retry'][key]=dict(attempt=n+1,next=now+(delays[n] if n<len(delays) else 86400))
        else:
            self.s['retry'].pop(key,None)
            self.s['faults'].pop(key,None)
        # Commit success, receipts and the cleared running marker together.
        self.s['running']=None
        self._save()

    def _capture(self,key,job,day):
        with self.collect(key,job) as result:
            destinations=job['destinations']
            if destinations:
                folder,manifest=result
                trusted(folder,True)
                path=folder/relative(manifest)
                require(path.resolve()==path and 0<trusted(path).st_size<=4<<20,'receipt')
                proof=dict(path=manifest,digest=hashlib.sha256(path.read_bytes()).hexdigest())
                if self.evidence:
                    instant,samples=self.evidence(key,path)
                    integer(instant,0,2**63-1)
                    proof['timestamp']=instant
                    proof['samples']=[dict(path=relative(p),digest=oid(h)) for p,h in samples]
                size=sum(p.stat().st_size for p in folder.rglob('*') if p.is_file())
                primary,*copies=destinations
                def upload(dest):
                    require(self.admit(dest,key,size),'admission')
                    return self.stores[dest].backup(self.host,key,folder,proof)
                try:
                    snap=oid(upload(primary))
                except Exception:
                    # A failed or ambiguous upload without a verified ID is never
                    # adopted. The inventory check blocks any unknown snapshot.
                    prior=next((r['id'] for r in reversed(self.s['points']) if r['task']==key),None)
                    fallback=dict(task=key,day=day,previous=prior,proof=proof,
                                  destinations=destinations,verified={})
                    for dest in copies:
                        try:
                            direct=oid(upload(dest))
                        except Exception:
                            continue
                        if not fallback['verified']:
                            self.s.setdefault('fallback',[]).append(fallback)
                        fallback['verified'][dest]=direct
                        self._save()
                    raise
                self.s['points'].append(dict(id=snap,host=self.host,task=key,day=day,
                    proof=proof,size=size,source=primary,targets=copies,sent={}))
            else:
                require(result is True,'delegated operation incomplete')
        self.s['slots'][key]=day

    def _send(self,point: ledger.Point,dest: str) -> None:
        require(self.admit(dest,point['task'],point['size']),'admission')
        copied=self.stores[dest].copy(self.stores[point['source']],point)
        point['sent'][dest]=oid(copied)

    def tick(self,now,*,deliver_only=False) -> ledger.Schedule:
        with exclusive(self.folder):
            self.s=self.status()
            local=dt.datetime.fromtimestamp(now,self.zone)
            day=local.date().isoformat()
            minute=local.hour*60+local.minute
            if self.s['running']:
                self.s['faults'][self.s['running']]='interrupted'
                self.s['running']=None
                self._save()
            for key,job in sorted(self.cfg['tasks'].items(),key=lambda x:x[1]['at']):
                if not deliver_only and minute>=job['at'] and self.s['slots'].get(key,'')<day:
                    self._attempt('collect.'+key,now,lambda:self._capture(key,job,day))
                for row in reversed(self.s['points']):
                    if row['task']==key:
                        for dest in row['targets']:
                            if dest not in row['sent']:
                                self._attempt('copy.'+row['id']+'.'+dest,now,
                                              lambda:self._send(row,dest),deliver_only)
            if self.s.get('fallback') and not set(self.s['faults'])-{'maintenance','reconcile'}:
                self._attempt('reconcile',now,self._reconcile,deliver_only)
            if not deliver_only and minute>=self.cfg['minute']:
                self._maintenance(local,now,day)
            return self.s

    def _maintenance(self,local,now,day):
        slots=self.s['slots']
        first=local.date().replace(day=1)
        first+=dt.timedelta(days=(self.cfg['weekday']-first.weekday())%7)
        monthly=first.isoformat()
        # A previous release may have acknowledged the first weekly slot before
        # the monthly receipt existed. Preserve that proof across later checks.
        if slots.get('.checked')==monthly:
            slots['.full']=monthly
        if day>=monthly and slots.get('.full','')<monthly:
            # One current-month read also covers a missed ordinary check. Keep
            # this slot stable while individual repositories finish on retries.
            self.s['check_due']=monthly
        elif local.weekday()==self.cfg['weekday'] and slots.get('.maintenance','')<day:
            if self.s.get('check_due')==slots.get('.checked') or 'check_due' not in self.s:
                self.s['check_due']=day
        weekly='check_due' in self.s
        full=weekly and dt.date.fromisoformat(self.s['check_due']).day<=7
        def service():
            if weekly and self.s['slots'].get('.checked')!=self.s['check_due']:
                for key,repo in self.stores.items():
                    slot='.checked.'+key
                    if self.s['slots'].get(slot)==self.s['check_due']:
                        continue
                    repo.identify()
                    repo.raw('check',*(['--read-data'] if full else []),consume=discard)
                    self.s['slots'][slot]=self.s['check_due']
                    self._save()
                # Retain the prune request across cleanup retries, not another full read.
                slots['.checked']=self.s['check_due']
                if full:
                    slots['.full']=self.s['check_due']
                self._save()
            if self.cfg['cleanup']:
                self._clean(True,weekly)
            self.s.pop('check_due',None)
            self.s['slots']['.maintenance']=day
        if (weekly or self.cfg['cleanup']) and self.s['slots'].get('.maintenance','')<day:
            self._attempt('maintenance',now,service)

    def _index(self):
        # Keep each snapshot tied to its repository. Retention may differ by store.
        known={key:{} for key in self.stores}
        latest={}
        def register(dest,snap,task):
            require(oid(snap) not in known[dest],'duplicate snapshot')
            known[dest][snap]=task
        for row in self.s['points']:
            task=row['task']
            require(set(row['sent'])==set(row['targets']),'pending copies')
            require([row['source'],*row['targets']]==self.cfg['tasks'][task]['destinations'],
                    'changed topology')
            latest[task]=row
            register(row['source'],row['id'],task)
            for dest,snap in row['sent'].items():
                register(dest,snap,task)
        for row in self.s.get('direct',[]):
            register(row['store'],row['id'],row['task'])
        for row in self.s.get('fallback',[]):
            for dest,snap in row['verified'].items():
                register(dest,snap,row['task'])
        return known,latest

    def untracked(self):
        """List repository snapshots missing from the local inventory without changing it."""
        with exclusive(self.folder):
            self.s=self.status()
            known,_=self._index()
            return [dict(store=store,id=row['id'],host=row.get('hostname'),
                         tags=row.get('tags'),time=row.get('time'),original=row.get('original'))
                    for store,repo in self.stores.items() for row in repo.snapshots()
                    if oid(row['id']) not in known[store]]

    def accept_untracked(self,store,*,confirm):
        """Confirm one direct upload by full ID for retention only. Never mark a task done."""
        with exclusive(self.folder):
            self.s=self.status()
            require(not self.s['running'],'interrupted work')
            known,latest=self._index()
            snap=oid(confirm)
            require(store in known and snap not in known[store],'unknown store or tracked snapshot')
            rows=[r for r in self.stores[store].snapshots() if r['id']==snap]
            require(len(rows)==1 and rows[0].get('hostname')==self.host
                    and not rows[0].get('original'),'unexpected snapshot')
            tags=rows[0].get('tags')
            require(isinstance(tags,list) and len(tags)==1 and tags[0] in latest
                    and store in self.cfg['tasks'][tags[0]]['destinations'],'unexpected task')
            self.s.setdefault('direct',[]).append(dict(store=store,id=snap,task=tags[0]))
            self._save()

    def _inventory(self,known):
        result={}
        for store,repo in self.stores.items():
            seen=result[store]={}
            for row in repo.snapshots():
                snap=oid(row['id'])
                require(snap not in seen and snap in known[store] and
                        row['tags']==[known[store][snap]] and row['hostname']==self.host,
                        'untracked point')
                seen[snap]=row
        return result

    def _reconcile(self):
        """Reclassify verified direct uploads only after a newer full delivery."""
        known,latest=self._index()
        seen=self._inventory(known)
        direct=[]
        checked=set()
        for row in self.s['fallback']:
            task=row['task']
            current=latest.get(task)
            require(current and current['id']!=row['previous'] and current['day']>=row['day']
                    and row.get('destinations')==[current['source'],*current['targets']]
                    and row.get('proof') and row['verified'],'recovery not proven')
            if task not in checked:
                for dest,snap in [(current['source'],current['id']),*current['sent'].items()]:
                    entry=seen[dest].get(snap)
                    require(entry and (dest==current['source'] or
                            entry.get('original')==current['id']),'missing recovery copy')
                    self.stores[dest].verify(snap,current['proof'])
                checked.add(task)
            for dest,snap in row['verified'].items():
                entry=seen[dest].get(snap)
                require(dest in current['targets'] and entry and not entry.get('original'),
                        'missing direct snapshot')
                self.stores[dest].verify(snap,row['proof'])
                direct.append(dict(store=dest,id=snap,task=task))
        # _attempt persists this transition with its success acknowledgement.
        self.s.setdefault('direct',[]).extend(direct)
        del self.s['fallback']

    def cleanup(self,*,apply=False,prune=False):
        with exclusive(self.folder):
            self.s=self.status()
            require(not self.s['running'],'interrupted work')
            if prune:
                for repo in self.stores.values():
                    repo.identify()
                    repo.raw('check',consume=discard)
            return self._clean(apply,prune)

    def _clean(self,apply,prune,*,approve=None):
        require(not apply or self.cfg['cleanup'] is True,'cleanup disabled')
        require(not self.s.get('fallback') and not set(self.s['faults'])-{'maintenance'},'unresolved jobs')
        known,latest=self._index()
        inventory=self._inventory(known)
        plans={}
        for store,repo in self.stores.items():
            seen=inventory[store]
            groups={k for k,j in self.cfg['tasks'].items() if store in j['destinations']}
            require(groups<=latest.keys(),'missing task')
            drop=[]
            for key in groups:
                group=repo.preview(self.host,key,self.cfg['stores'][store])
                ids={r['id'] for r in group['keep']}
                remove={r['id'] for r in group['remove'] or []}
                current=latest[key]
                newest=current['id'] if store==current['source'] else current['sent'][store]
                require(newest in ids and not ids & remove and
                        ids|remove=={k for k in seen if known[store][k]==key},'unsafe retention')
                drop.extend(sorted(remove))
            require(self.admit(store,None,0),'admission')
            plans[store]=drop
        if approve is not None:
            # The caller may journal the complete validated plan, never modify it.
            require(approve({k:tuple(v) for k,v in plans.items()}) is True,'retention declined')
        for store,ids in plans.items():
            repo=self.stores[store]
            repo.identify()
            if ids and apply:
                repo.raw('forget',*ids,consume=discard)
            if prune:
                repo.raw('prune',*([] if apply else ['--dry-run']),consume=discard)
        if apply:
            remaining=self._inventory(known)
            for store,rows in remaining.items():
                require(set(rows)==set(inventory[store])-set(plans[store]),'retention drift')
            self.s['points']=[r for r in self.s['points']
                    if r['id'] in remaining[r['source']] or
                    any(snap in remaining[dest] for dest,snap in r['sent'].items())]
            if 'direct' in self.s:
                self.s['direct']=[r for r in self.s['direct'] if r['id'] in remaining[r['store']]]
            self._save()
        return plans


def retain(folder,host,zone,cfg,stores,points,*,fallback=(),admit=None,apply=False,approve=None):
    """Project ordered receipts under the caller's existing lease, without touching its index.

    A write requires explicit approval of all stores' IDs before the first forget.
    Return the plan and the surviving receipts only after verifying the inventory.
    The caller owns durable acknowledgements and recovery of interrupted writes.
    """
    trusted(folder,True)
    require(type(apply) is bool and (callable(approve) if apply else approve is None),
            'explicit retention approval required for writes only')
    with tempfile.TemporaryDirectory(dir=folder) as work:
        job=Engine(Path(work),host,zone,cfg,stores,None,admit=admit)
        job.s=job.status()
        job.s['points']=deepcopy(list(points))
        pending=deepcopy(list(fallback))
        if pending:
            job.s['fallback']=pending
            job._reconcile()
        plan=job._clean(apply,False,approve=approve)
        return dict(plan=plan,points=job.s['points'],direct=job.s.get('direct',[]))
