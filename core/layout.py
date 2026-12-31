"""Generate an inert deployment image. Never enable, start or reload a unit."""
from string import Template
from .contracts import fields, integer, name, matches, relative
from .state import require


def validate(spec,hooks,*,monitor_interval=None):
    fields(spec,'label account tasks writers','reader')
    for word in ('label','account'):
        matches(spec[word],r'[a-z][a-z0-9_-]{0,30}')
        require(spec[word] not in ('root','nobody'),'reserved identity')
    def action(ref):
        require(hooks[name(ref)]['kind']=='action','expected an action hook')
    require(type(spec['tasks']) is list and type(spec['writers']) is dict,'rollout table')
    seen=set()
    for task in spec['tasks']:
        fields(task,'id hook')
        key=name(task['id'])
        require(key not in seen,'duplicate task')
        action(task['hook'])
        seen.add(key)
    for key,item in spec['writers'].items():
        name(key)
        require(key not in seen,'ambiguous action')
        fields(item,'hook','interval lock_group')
        if 'lock_group' in item:
            name(item['lock_group'])
        action(item['hook'])
        if item.get('interval')=='monitor':
            require(monitor_interval is not None,'monitor disabled')
            item['interval']=monitor_interval
        if 'interval' in item:
            integer(item['interval'],1,86400)
    if 'reader' in spec:
        item=spec['reader']
        fields(item,'id export credential')
        key=name(item['id'])
        require(key not in seen and key not in spec['writers'],'duplicate reader')
        action(item['export'])
        require(item['credential'].startswith('/'),'absolute credential path')
        relative(item['credential'][1:])


def render(spec,prefix,generation,python,reader=None):
    for path in (prefix,python):
        require(path.is_absolute() and path.resolve()==path,'indirect program')
        relative(str(path)[1:])
    label,account=spec['label'],spec['account']
    folder=prefix/'versions'/generation
    entry='/usr/bin/'+label
    runtime='/run/'+label
    values=dict(root=str(prefix),generation=generation,python=str(python),runtime=runtime,
                name=label,user=account,entry=entry,slot=str(folder/'pair/slots/current'),
                marker=str(prefix/'grants'/generation))
    files={}
    def add(path,template,mode=0o644,**extra):
        require(path not in files,'file collision')
        files[relative(path)]=(mode,Template(template).substitute(values,**extra).encode())
    add(entry[1:],"""#!/bin/sh
set -eu
exec $python -IBS $slot/core/operate.py $root $generation "$$@"
""",0o755)
    add('etc/sysusers.d/'+label+'.conf','u $user - "Status reader" /nonexistent /usr/sbin/nologin\n')
    add('etc/tmpfiles.d/'+label+'.conf',
        'd $runtime 0755 root root -\nd $runtime/status 0750 root $user -\n')
    units='etc/systemd/system/'
    header='[Unit]\nConditionPathExists=$marker\nAfter=network-online.target\n'
    for key,item in spec['writers'].items():
        if 'interval' not in item:
            continue
        base=label+'-'+key
        add(units+base+'.service',header+"""
[Service]
Type=oneshot
UMask=0077
ExecStart=$entry run $key
TimeoutStartSec=infinity
""",key=key)
        add(units+base+'.timer',"""[Unit]
ConditionPathExists=$marker
[Timer]
OnActiveSec=$seconds
OnUnitInactiveSec=$seconds
Unit=$base.service
[Install]
WantedBy=timers.target
""",seconds=item['interval'],base=base)
    if 'reader' in spec:
        item=spec['reader']
        require(type(reader) is bytes and reader,'missing reader')
        program='usr/libexec/'+label+'/'+item['id']+'.pyz'
        files[program]=(0o444,reader)
        add(units+label+'-'+item['id']+'.service',header+"""
[Service]
User=$user
Group=$user
UMask=0077
LoadCredential=$file:$secret
ExecStart=/usr/lib/$name/python/bin/python3 -IBS /$program
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
InaccessiblePaths=-$root -/run/docker.sock -/run/containerd
LimitCORE=0
Restart=on-failure
[Install]
WantedBy=multi-user.target
""",program=program,secret=item['credential'],file=item['credential'].split('/')[-1])
    return files
