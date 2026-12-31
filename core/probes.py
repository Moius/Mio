"""Small bounded read-only probes. Emit only stable classifications and metrics."""
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess as sp
import time
from urllib.parse import urljoin,urlsplit
from .state import require


def command(*args):
    return sp.check_output(args,timeout=10,stdin=sp.DEVNULL,stderr=sp.DEVNULL,text=True,
                           env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':'/nonexistent'}).strip()


def grade(n,thresholds):
    return 'critical' if n>=thresholds[1] else 'warning' if n>=thresholds[0] else 'ok'


def resources(mount,limits):
    # A missing mount can leave a perfectly healthy directory on the parent disk.
    with Path('/proc/self/mountinfo').open('rb') as table:
        if not any(row.split()[4]==os.fsencode(mount) for row in table):
            return dict(status='critical',reason='mount')
    def cpu():
        counts=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
        return sum(counts),sum(counts[3:5])
    start=cpu()
    memory={k.rstrip(':'):int(v) for k,v,*_ in
            (line.split() for line in Path('/proc/meminfo').read_text().splitlines())}
    disk=os.statvfs(mount)
    time.sleep(.15)
    total,idle=(b-a for a,b in zip(start,cpu()))
    require(total>0 and 0<=idle<=total,'bad counter')
    metrics=dict(cpu=round(100*(total-idle)/total,1),
                 memory=round(100*(1-memory['MemAvailable']/memory['MemTotal']),1),
                 disk=round(100*(1-disk.f_bfree/disk.f_blocks),1))
    return dict(status=grade(max(metrics.values()),limits),**metrics)


def docker(target,run):
    raw=run('docker','container','inspect','--format','{{json .State}}',target)
    doc=json.loads(raw)
    health=doc.get('Health',{}).get('Status','none')
    live=doc['Running'] is True and not any(doc.get(k) for k in ('Paused','Dead','Restarting'))
    return dict(status='critical' if not live or health not in ('healthy','none','starting') else
                'warning' if health=='starting' else 'ok',running=live,health=health)


def request(url,address,timeout):
    uri=urlsplit(url)
    conn=http.client.HTTPSConnection(uri.hostname,uri.port or 443,timeout=timeout)
    if address:
        conn._create_connection=lambda addr,*args,**kw:socket.create_connection((address,addr[1]),timeout)
    try:
        conn.connect()
        expiry=ssl.cert_time_to_seconds(conn.sock.getpeercert()['notAfter'])
        conn.request('GET',uri.path or '/',headers={'Connection':'close'})
        response=conn.getresponse()
        return response.status,response.getheader('Location'),expiry
    finally:
        conn.close()


def endpoint(spec,now,get=request):
    url=spec['url']
    status,location,end=get(url,spec.get('address'),spec.get('timeout_seconds',8))
    match=status==spec['expected_status']
    if 300<=status<400:
        match=match and bool(location) and urljoin(url,location)==spec.get('location')
    days=int((end-now)//86400)
    warn,danger=spec.get('cert_days',[21,7])
    level='critical' if not match or days<=danger else 'warning' if days<=warn else 'ok'
    return dict(status=level,http=status,expected=match,cert_days=days)


def sample(specs,now,hook,*,run=command,get=request):
    rows={}
    for key,spec in specs.items():
        kind=spec['kind']
        try:
            if kind=='host':
                row=resources(spec['mount'],spec['thresholds'])
            elif kind=='unit':
                live=run('systemctl','show','--property=ActiveState','--value',spec['target'])=='active'
                row=dict(status='ok' if live else 'critical',active=live)
            elif kind=='docker':
                row=docker(spec['target'],run)
            elif kind=='https':
                row=endpoint(spec,now,get)
            else:
                reply=hook(spec['hook'],key)
                row=dict(reply['metrics'],status=reply['state'])
        except ssl.SSLCertVerificationError:
            row=dict(status='critical',reason='tls')
        except (OSError,http.client.HTTPException):
            row=dict(status='critical' if kind=='https' else 'unknown',reason='connection')
        except Exception:
            row=dict(status='unknown')
        rows[key]=dict(row,at=int(now))
    return rows
