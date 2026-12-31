"""Read-only inventory and deterministic planning. No service changes or Git writes."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import subprocess as sp
import tempfile
from zoneinfo import ZoneInfo
from .contracts import config, name, relative
from .state import encode, read, require, trusted, syncdir
from .installer import SITE

MODES=('new','expand','restore','inspect','resume')


def query(*args):
    try:
        return sp.check_output(args,timeout=8,stderr=sp.DEVNULL,stdin=sp.DEVNULL,
            text=True,env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':'/nonexistent',
                           'DOCKER_HOST':'unix:///var/run/docker.sock'}).strip()
    except (OSError,sp.SubprocessError):
        return None


def interfaces(raw):
    result={}
    for row in json.loads(raw):
        key=row['ifname']
        if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}',key):
            continue
        addresses={'ipv4':[],'ipv6':[]}
        for item in row.get('addr_info',[]):
            if item.get('scope')=='global':
                addr=ipaddress.ip_address(item['local'])
                addresses['ipv'+str(addr.version)].append(str(addr))
        result[key]={k:sorted(set(v)) for k,v in addresses.items()}
    return result


def detect(base=None,run=query):
    try:
        distro=platform.freedesktop_os_release()
    except OSError:
        distro={}
    service=run('systemctl','show','--property=ActiveState','--value','docker.service')
    manager=run('systemctl','--version')
    output=dict(os={k:distro.get(k) for k in ('ID','VERSION_ID')},
          architecture=platform.machine(),libc=list(platform.libc_ver()),cpus=os.cpu_count(),
          memory_mib=int(re.search(r'^MemTotal:\s+(\d+)',Path('/proc/meminfo').read_text(),re.M)[1])//1024,
          systemd=Path('/run/systemd/system').is_dir(),
          manager=manager.splitlines()[0] if manager else None,docker_state=service,
          docker=run('docker','version','--format','{{.Server.Version}}') if service=='active' else None,
          compose=run('docker','compose','version','--short'),mounts={},tools={})
    raw=run('ip','-j','address','show')
    output['interfaces']=interfaces(raw) if raw is not None else None
    ports=set()
    for family in ('4','6'):
        lines=run('ss','-H','-lntu'+family)
        if lines is None:
            ports=None
            break
        for line in lines.splitlines():
            parts=line.split()
            if len(parts)>=5 and parts[0] in ('tcp','udp'):
                port=parts[4].rsplit(':',1)[-1]
                if port.isdecimal():
                    ports.add(parts[0]+family+'/'+port)
    output['ports']=sorted(ports) if ports is not None else None
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        target=line.split()[4]
        kind=line.split(' - ',1)[1].split()[0]
        if target!='/' and (target.startswith(('/sys/','/proc/','/dev/','/run/')) or
                           kind in ('proc','sysfs','tmpfs','overlay','squashfs','devtmpfs','cgroup2','autofs')):
            continue
        target=re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),target)
        if not re.fullmatch(r'/[A-Za-z0-9_./ -]*',target):
            continue
        try:
            if not Path(target).is_dir():
                continue
            fs=os.statvfs(target)
            output['mounts'][target]=dict(type=kind,total=fs.f_blocks*fs.f_frsize,free=fs.f_bavail*fs.f_frsize)
        except OSError:
            output['mounts'][target]=None
    if base is not None:
        require(base.is_absolute() and base.resolve()==base,'indirect tooling base')
        for tool in ('git','python','restic','rclone'):
            current=base/tool/'active.json'
            if not os.path.lexists(current):
                output['tools'][tool]=None
                continue
            try:
                require(current.resolve()==current,'indirect record')
                item=read(current)['current']
                version=item['version']
                require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:\+[0-9A-Za-z.-]+)?',version),'version')
                output['tools'][tool]=version
            except (OSError,KeyError,ValueError,TypeError):
                output['tools'][tool]='invalid'
    return output


def blank(site,zone):
    name(site)
    ZoneInfo(relative(zone))
    return dict(zip(SITE, [f'''schema = 1
[site]
id = "{site}"
timezone = "{zone}"
[paths]
data = "/srv/{site}"
state = "/var/lib/{site}"
config = "/etc/{site}"
[features]
docker = false
monitor = false
backup = false
telegram = false
sync = false
'''.encode(),b'schema=1\n[resources]\n[hooks]\n',
        b'schema=1\n[monitor]\ninterval_seconds=300\n[probes]\n']))


def inputs(folder):
    require(folder.resolve()==folder,'indirect target')
    data={}
    for key in SITE:
        f=folder/key
        require(f.is_file() and not f.is_symlink() and f.stat().st_size<=65536,'bad input')
        data[key]=f.read_bytes()
    return data


def write_blank(destination,site,zone):
    """Write only newly generated whitelisted fields, never inventory or copied input."""
    data=blank(site,zone)
    config(*(data[k] for k in SITE))
    require(destination.is_absolute() and destination.resolve()==destination and
            not os.path.lexists(destination),'existing or indirect target')
    trusted(destination.parent,True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        stage=Path(tmp)/'target'
        stage.mkdir(mode=0o700)
        for key,body in data.items():
            path=stage/key
            path.write_bytes(body)
            path.chmod(0o600)
        stage.rename(destination)
        syncdir(destination.parent)


def preview(mode,settings,facts,*,prior=None):
    require(mode in MODES,'mode')
    site,services,monitor=config(*(settings[k] for k in SITE))
    origin=mode
    if mode=='resume':
        require(prior and prior.get('mode') in ('new','expand','restore'),'no previous plan')
        origin=prior['mode']
    features=site['features']
    if origin=='new':
        require(not any(features.values()) and not services['resources'] and not services['hooks']
                and not monitor['probes'],'new target must be blank')
    host=site.get('host',{})
    changes=[]
    def diff(key,wanted,actual):
        if wanted!=actual:
            changes.append(dict(field=key,expected=wanted,observed=actual))
    if 'architecture' in host:
        diff('architecture',host['architecture'],facts['architecture'])
    nic=host.get('interface')
    devices=facts['interfaces']
    if nic:
        diff('interface',nic,nic if nic in (devices or {}) else sorted(devices) if devices else None)
    for key in ('ipv4','ipv6'):
        if key in host:
            present=None if devices is None else sorted({a for k,v in devices.items()
                                                        if not nic or k==nic for a in v[key]})
            diff(key,sorted(host[key]),present)
    for target in host.get('mounts',[]):
        diff('mount '+target,True,bool(facts['mounts'].get(target)))
    for port in host.get('ports',[]):
        diff('available '+port,True,None if facts['ports'] is None else port not in facts['ports'])
    for tool in ('git','python')+ (('restic','rclone') if features['backup'] or origin=='restore' else ()):
        if not facts['tools'].get(tool) or facts['tools'][tool]=='invalid':
            diff(tool,'managed',facts['tools'].get(tool))
    if any(features[k] for k in ('monitor','telegram','backup')):
        diff('systemd',True,facts['systemd'])
    if features['docker']:
        for tool in ('docker','compose'):
            diff(tool,True,bool(facts[tool]))
    steps=[]
    if origin!='inspect':
        steps=['review-differences','verify-tools']
        if features['docker']:
            steps+=['reuse-running-docker' if host.get('reuse_docker') else 'review-container-runtime']
        if origin=='restore':
            steps+=['verify-recovery-source','confirm-single-writer','restore-into-staging']
        steps+=['review-target']
        steps+=['review-'+k for k in ('backup','monitor','telegram','sync') if features[k]]
    # Changes in free bytes must not invalidate an unrelated planning checkpoint.
    stable=dict(facts,mounts={k:(v and v['type']) for k,v in facts['mounts'].items()})
    config_id=hashlib.sha256(b''.join(hashlib.sha256(settings[k]).digest() for k in SITE)).hexdigest()
    result=dict(schema=1,site=site['site']['id'],mode=origin,steps=steps,differences=changes,
                config=config_id,environment=hashlib.sha256(encode(stable)).hexdigest(),
                resources=len(services['resources']),probes=len(monitor['probes']),apply=False)
    if mode=='resume':
        require(encode(prior)==encode(result),'plan changed, review a fresh preview')
    return result
