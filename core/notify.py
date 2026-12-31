"""Private observations become typed public metrics and correlated delivery events."""
import datetime as dt
from fnmatch import fnmatchcase
import http.client
import json
import math
import os
import re
import stat
import tempfile
from zoneinfo import ZoneInfo
from .state import exclusive, read, require, save, syncdir
from .contracts import aliases as validate_aliases, integer, matches, name

LEVEL={'ok':0,'info':0,'warning':2,'unknown':2,'critical':3}


def publish(path,doc,gid):
    parent=path.parent
    info=parent.stat()
    require(parent.resolve()==parent and info.st_uid==0 and info.st_gid==gid and gid>0
            and stat.S_IMODE(info.st_mode)==0o750,'unsafe publication directory')
    raw=json.dumps(doc,allow_nan=False).encode()
    require(len(raw)<=262144,'snapshot too large')
    f=tempfile.NamedTemporaryFile(dir=parent,delete=False)
    try:
        with f:
            f.write(raw)
            f.flush()
            os.fchown(f.fileno(),0,gid)
            os.fchmod(f.fileno(),0o640)
            os.fsync(f.fileno())
        os.replace(f.name,path)
        syncdir(parent)
    finally:
        if os.path.lexists(f.name):
            os.unlink(f.name)


def public(rows,generated,ttl,allowed,*,aliases=None,original_keys=None):
    """Only explicitly named checks leave the private view."""
    if original_keys is None:
        names=validate_aliases({} if aliases is None else aliases)
    else:
        require(aliases is None and type(original_keys) in (list,tuple,set),'select one public key map')
        names={matches(k,r'[A-Za-z0-9][A-Za-z0-9_.-]{0,80}'):k for k in original_keys}
    integer(ttl,1,3600)
    integer(generated,0,2**63-1)
    result={}
    for key,row in rows.items():
        matches(key,r'[A-Za-z0-9][A-Za-z0-9_.-]{0,80}')
        require(row['status'] in LEVEL,'status')
        if key not in names:
            continue
        item={k:v for k,v in row.items() if k in allowed and
              type(v) in (bool,int,float) and math.isfinite(v)}
        item['status']=row['status']
        if row.get('health') in ('healthy','unhealthy','starting','none'):
            item['health']=row['health']
        result[names[key]]=item
    return dict(schema=1,generated=generated,expires=generated+ttl,checks=result)


def incidents(rows,dependencies,group=lambda key:key,adjust=lambda key,row,level:level):
    observed={}
    for key,row in rows.items():
        if any(key!=rule['parent'] and rows.get(rule['parent'],{}).get('status') in rule['states'] and
               any(fnmatchcase(key,p) for p in rule['children']) and
               ('reason' not in rule or row.get('reason')==rule['reason'])
               for rule in dependencies):
            continue
        level=adjust(key,row,LEVEL[row['status']])
        integer(level,0,3)
        code=group(key)
        item=observed.setdefault(code,dict(level=0,members=[],uncertain=False))
        item['level']=max(item['level'],level)
        if level:
            item['members'].append(key)
        item['uncertain'] |= row['status']=='unknown'
    return observed


def dispatch(state,observed,now,send,render,rows):
    previous=state.get('reported',{})
    members=state.setdefault('members',{})
    changes={}
    visible={k for k in rows if rows[k]['status'] in ('ok','info')}
    for code,item in observed.items():
        old=previous.get(code,0)
        level=item['level']
        if level:
            members[code]=sorted(set(members.get(code,[])).union(item['members']))
        if level>old or (old and not level and not item['uncertain']
                         and set(members.get(code,[]))<=visible):
            changes[code]=level
    if not changes:
        state.pop('unsent',None)
        return
    pending=state.get('unsent',{})
    if pending.get('events')!=changes:
        pending={}
    if now<pending.get('next',0):
        return
    try:
        send(render(changes,previous,observed,rows))
    except Exception:
        attempt=pending.get('attempt',0)+1
        delay=600 if attempt==1 else 1200 if attempt==2 else 86400
        state['unsent']=dict(events=changes,attempt=attempt,next=now+delay)
        return
    state.pop('unsent',None)
    state['reported']={k:v for k,v in (previous|changes).items() if v}
    state['members']={k:v for k,v in members.items() if k in state['reported']}
    state['last_delivery']=now


def heartbeat(host,credential):
    matches(host,r'[a-zA-Z0-9.-]+')
    matches(credential,r'[A-Za-z0-9_-]{16,160}')
    conn=http.client.HTTPSConnection(host,timeout=8)
    try:
        conn.request('GET','/'+credential)
        response=conn.getresponse()
        require(response.status==200 and response.read(16).strip()==b'OK','heartbeat rejected')
    finally:
        conn.close()


def cycle(folder,rows,generated,*,ttl,zone,routes,eligible,beat,clock,write,allowed,
          aliases=None,dependencies=(),send=None,render=None,group=lambda k:k,adjust=lambda k,r,n:n):
    """Run once under the timer lock. Persist an acknowledgement before the next request."""
    with exclusive(folder):
        path=folder/'delivery.json'
        ledger=read(path) if path.exists() else {}
        rows=dict(rows)
        require(all(k!='publication' and not k.startswith('heartbeat.') for k in rows),
                'reserved probe')
        public(rows,generated,ttl,allowed,aliases=aliases)
        require(generated<=clock()<generated+ttl,'expired observation')
        tz=ZoneInfo(zone)
        date=dt.datetime.fromtimestamp(generated,tz).date()
        beats=ledger.setdefault('heartbeat',{})
        for key,rule in routes.items():
            name(key)
            last=beats.setdefault(key,{})
            now=clock()
            period=rule['period']
            if last.get('period')!=period:
                last=beats[key]=dict(period=period)
            slot=date.toordinal() if period=='day' else generated//period
            valid=(eligible.get(key) is True and generated<=now<generated+ttl and
                   dt.datetime.fromtimestamp(now,tz).date()==date)
            if valid and slot>last.get('slot',-1):
                try:
                    beat(key)
                except Exception:
                    last['failed']=True
                else:
                    last.update(slot=slot,failed=False,ack_at=int(clock()))
                save(path,ledger)
            rows['heartbeat.'+key]=dict(status='warning' if last.get('failed') else
                                        'ok' if valid else 'info')
        view=public(rows,generated,ttl,allowed,aliases=aliases)
        try:
            require(clock()<view['expires'],'expired snapshot')
            write(view)
        except (OSError,ValueError):
            rows['publication']=dict(status='critical')
        else:
            rows['publication']=dict(status='ok')
        if send is not None:
            incidents_now=incidents(rows,dependencies,group,adjust)
            dispatch(ledger.setdefault('alerts',{}),incidents_now,int(clock()),send,render,rows)
        save(path,ledger)
        require(rows['publication']['status']=='ok','publication failed')
        return view
