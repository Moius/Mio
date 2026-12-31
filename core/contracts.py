"""Strict, versioned inputs. No discovery, defaults tied to a host, or command strings."""
import ipaddress
import re
import tomllib
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo
from .state import require

API = dict(config=1, hook=1, receipt=1, state=1)
KINDS = {'build', 'collect', 'probe', 'preflight', 'verify', 'action'}


def fields(row, required, optional=''):
    keys = set(required.split())
    require(type(row) is dict and keys <= row.keys() <= keys.union(optional.split()),
            'missing or unknown fields')


def matches(value, pattern):
    require(type(value) is str and re.fullmatch(pattern, value), 'invalid field')
    return value


def name(value):
    return matches(value, r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}')


def oid(value):
    return matches(value, r'[0-9a-f]{64}')


def relative(path):
    matches(path, r'[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,254}')
    parts = path.split('/')
    require(all(p and not p.startswith('.') for p in parts), 'unsafe path')
    return path


def integer(n, low, high):
    require(type(n) is int and low <= n <= high, 'invalid integer')


def table(raw):
    require(len(raw) <= 65536, 'oversize config')
    value = tomllib.loads(raw.decode('utf8'))
    integer(value.get('schema'), 1, 1)
    return value


def lock(raw):
    doc = table(raw)
    fields(doc, 'schema framework compatibility runtime')
    require(doc['runtime'] == {"python_minimum": "3.12", "python_series": "3.14"}, 'runtime mismatch')
    require(doc['compatibility'] == API and all(type(i) is int for i in doc['compatibility'].values()),
            'incompatible contract')
    fw = doc['framework']
    fields(fw, 'repository version object_format commit tree')
    require(fw['object_format'] == 'sha256', 'object format mismatch')
    matches(fw['repository'], r'https://[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9_./-]+[.]git')
    relative(urlsplit(fw['repository']).path[1:])
    matches(fw['version'], r'v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?')
    oid(fw['commit'])
    oid(fw['tree'])
    return fw


def hook(spec):
    fields(spec, 'kind executable timeout_seconds run_as network','interpreter')
    require(spec.get('interpreter') in (None,'python'),'unsupported interpreter')
    require(spec['kind'] in KINDS and relative(spec['executable']).startswith('hooks/'), 'hook')
    name(spec['run_as'])
    integer(spec['timeout_seconds'], 1, 86400)
    require(type(spec['network']) is bool, 'network')


def aliases(mapping):
    require(type(mapping) is dict, 'expected alias table')
    for key,value in mapping.items():
        matches(key,r'[A-Za-z0-9][A-Za-z0-9_.-]{0,80}')
        name(value)
    require(len(set(mapping.values()))==len(mapping),'duplicate alias')
    return mapping


def automatic(policy, *, batch=False):
    """Callers must declare batch intent before starting any resource."""
    require(not batch or policy.get('batch') is True,'batch not allowed')
    require(not policy.get('confirmation',False) and policy.get('automatic_rollback',True) is True,
            'resource requires standalone handling')


def _resource(res,features,hooks):
    fields(res, 'kind hooks', 'service source image policy')
    require(res['kind'] in ('compose', 'custom'), 'resource kind')
    if res['kind'] == 'compose':
        require(features['docker'] and res.get('source') in ('registry', 'build'), 'source')
        matches(res.get('service'), r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*')
        if res['source']=='registry' or 'image' in res:
            relative(res.get('image'))
        if res['source']=='build':
            require('build' in res['hooks'], 'build hook required')
    else:
        require('action' in res['hooks'] and not {'service','source','image'} & res.keys(),
                'custom resource')
    policy = res.get('policy', {})
    fields(policy, '', 'batch automatic_rollback confirmation stop_timeout verification')
    for key, value in policy.items():
        if key == 'verification':
            require(res['kind']=='compose' and value in ('running','health','hook'),
                    'unknown verification mode')
        elif key == 'stop_timeout':
            require(res['kind']=='compose','stop timeout requires compose')
            integer(value, 1, 86400)
        else:
            require(type(value) is bool, 'policy')
    require(type(res['hooks']) is dict, 'hook bindings')
    if res['kind']=='compose' and 'verification' in policy:
        require((policy['verification']=='hook') == ('verify' in res['hooks']),
                'verification hook mismatch')
    for phase, key in res['hooks'].items():
        require(phase in KINDS and hooks.get(key, {}).get('kind') == phase, 'hook binding')


def _host(host):
    fields(host,'','interface ipv4 ipv6 mounts ports architecture reuse_docker')
    for k in ('interface','architecture'):
        if k in host:
            matches(host[k],r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}')
    for k in ('ipv4','ipv6','mounts','ports'):
        require(type(host.get(k,[])) is list,'host values')
    for version in (4,6):
        key='ipv'+str(version)
        if key in host:
            for value in host[key]:
                require(type(value) is str and ipaddress.ip_address(value).version==version,'address')
            host[key]=sorted({str(ipaddress.ip_address(value)) for value in host[key]})
    for path in host.get('mounts',[]):
        require(path=='/' or path.startswith('/') and relative(path[1:]),'mount')
    for i,port in enumerate(host.get('ports',[])):
        matches(port,r'(tcp|udp)[46]/[0-9]{1,5}')
        protocol,number=port.split('/')
        integer(int(number),1,65535)
        host['ports'][i]=f'{protocol}/{int(number)}'


def _probe(probe,features,hooks):
    require(type(probe) is dict, 'probe')
    if probe.get('kind') == 'https':
        fields(probe, 'kind url expected_status','location address cert_days timeout_seconds')
        require(type(probe['url']) is str and not any(
            c.isspace() or ord(c) < 32 for c in probe['url']), 'probe URL')
        url = urlsplit(probe['url'])
        require(url.scheme == 'https' and url.hostname and url.username is None
                and not url.query and not url.fragment, 'probe URL')
        integer(probe['expected_status'], 100, 599)
        if 300<=probe['expected_status']<400:
            dest=urlsplit(probe.get('location',''))
            require(dest.scheme in ('https','http') and dest.hostname and dest.username is None
                    and not dest.query and not dest.fragment,'redirect target')
        else:
            require('location' not in probe,'unexpected redirect')
        if 'address' in probe:
            ipaddress.ip_address(probe['address'])
        if 'timeout_seconds' in probe:
            integer(probe['timeout_seconds'],1,120)
        if 'cert_days' in probe:
            warn,critical=probe['cert_days']
            integer(warn,1,3650)
            integer(critical,0,warn-1)
    elif probe.get('kind')=='host':
        fields(probe,'kind mount thresholds')
        path=probe['mount']
        require(path=='/' or path.startswith('/') and relative(path[1:]),'mount')
        warn,critical=probe['thresholds']
        integer(warn,1,99)
        integer(critical,warn+1,100)
    elif probe.get('kind') in ('unit','docker'):
        fields(probe,'kind target')
        matches(probe['target'],r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,150}')
        require(probe['kind']!='docker' or features['docker'],'docker disabled')
    else:
        fields(probe, 'kind hook')
        require(probe['kind'] == 'hook' and hooks.get(probe['hook'], {}).get('kind') == 'probe',
                'probe binding')


def _monitor(m,features,hooks):
    fields(m, 'schema monitor probes','heartbeat dependencies aliases')
    aliases(m.get('aliases',{}))
    fields(m['monitor'], 'interval_seconds')
    integer(m['monitor']['interval_seconds'], 1, 86400)
    require(not m['probes'] or features['monitor'], 'monitor disabled')
    require('publication' not in m['probes'],'reserved probe')
    for probe in m['probes'].values():
        _probe(probe,features,hooks)
    require(features['monitor'] or not m.get('heartbeat'),'monitor disabled')
    for key,spec in m.get('heartbeat',{}).items():
        name(key)
        fields(spec,'period')
        if spec['period']!='day':
            integer(spec['period'],1,86400)
    for rule in m.get('dependencies',[]):
        fields(rule,'parent states children','reason')
        matches(rule['parent'],r'[A-Za-z0-9_.-]+')
        require(type(rule['states']) is list and rule['states'] and
                set(rule['states'])<={'critical','unknown','warning'},'invalid dependency')
        require(type(rule['children']) is list and rule['children'],'missing children')
        for pattern in rule['children']:
            matches(pattern,r'[A-Za-z0-9_.*-]+')
        if 'reason' in rule:
            name(rule['reason'])


def config(site, services, monitor):
    s, r, m = map(table, (site, services, monitor))
    fields(s, 'schema site paths features','host backup')
    fields(s['site'], 'id timezone')
    name(s['site']['id'])
    ZoneInfo(relative(s['site']['timezone']))
    fields(s['paths'], 'data state config')
    for path in s['paths'].values():
        require(type(path) is str and path.startswith('/'), 'absolute path required')
        relative(path[1:])
    features = s['features']
    fields(features, 'docker backup monitor telegram sync')
    require(all(type(v) is bool for v in features.values()), 'feature flag')
    require(not features['telegram'] or features['monitor'], 'monitor required')
    fields(r, 'schema resources hooks','rollout')
    for group in (r['resources'], r['hooks'], m.get('probes')):
        require(type(group) is dict, 'expected table')
        for key in group:
            name(key)
    hooks = r['hooks']
    for spec in hooks.values():
        hook(spec)
    for res in r['resources'].values():
        _resource(res,features,hooks)
    if 'host' in s:
        _host(s['host'])
        reuse=s['host'].get('reuse_docker',False)
        require(type(reuse) is bool and (not reuse or features['docker']), 'invalid Docker reuse')
    if 'backup' in s:
        from .backup import policy
        policy(s['backup'],hooks)
        require(features['backup'] or not s['backup']['tasks'],'backup disabled')
    _monitor(m,features,hooks)
    if 'rollout' in r:
        from .layout import validate
        interval=m['monitor']['interval_seconds'] if features['monitor'] else None
        validate(r['rollout'],hooks,monitor_interval=interval)
    return s, r, m
