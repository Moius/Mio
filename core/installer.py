"""Install a local reviewed pair into a dedicated prefix, never into the system root."""
import ctypes
import os
from pathlib import Path
import stat
from string import Template
import tempfile

from .contracts import API, config, fields, integer, lock, name, oid, relative, table
from .sources import Source, sha
from .state import encode, exclusive, read, require, save, syncdir, trusted

MANIFEST = 'manifest.json'
SITE = ('site.toml', 'services.toml', 'monitor.toml')


def declarations(src, allowed):
    doc = table(src.archive(['install.toml'])['install.toml'])
    fields(doc, 'schema files')
    files = doc['files']
    require(type(files) is dict, 'expected file map')
    for dest, row in files.items():
        require(relative(dest).partition('/')[0] in allowed and '/' in dest, 'reserved destination')
        fields(row, 'source mode', 'template')
        relative(row['source'])
        require(row['mode'] in ('0600', '0640', '0644', '0700', '0750', '0755'), 'file mode')
        require(type(row.get('template', False)) is bool, 'template flag')
    return files


def plan(framework, deployment, commit, site, repository):
    """The caller supplies the approved deployment commit and permitted framework URL."""
    dep = Source(deployment, commit)
    folder = 'targets/' + name(site) + '/'
    inputs = dep.archive(['framework.lock', *(folder+s for s in SITE)])
    fw = lock(inputs['framework.lock'])
    require(fw['repository'] == repository, 'wrong repository')
    lib = Source(framework, fw['commit'])
    lib.check_version(fw)
    settings, resources, _ = config(*(inputs[folder+s] for s in SITE))
    require(settings['site']['id'] == site, 'site mismatch')
    values = dict(site=site, timezone=settings['site']['timezone'],
                  framework=lib.commit, deployment=dep.commit)
    entries, data = {}, {}
    public = declarations(lib, {'core', 'bin', 'templates'})
    require(any(dest.startswith('core/') for dest in public), 'empty framework')
    private = declarations(dep, {'hooks', 'assets'})
    for item in SITE:
        private['site/'+item] = dict(source=folder+item, mode='0600')
    private['site/framework.lock'] = dict(source='framework.lock', mode='0600')
    for spec in resources['hooks'].values():
        mode = private.get(spec['executable'], {}).get('mode', '0')
        require(int(mode, 8) & 0o100, 'uninstalled hook')
    for origin, src, files in [('framework', lib, public), ('deployment', dep, private)]:
        raw = src.archive(row['source'] for row in files.values())
        for dest, row in files.items():
            require(dest not in data, 'duplicate destination')
            key = row['source']
            body = raw[key]
            if key in inputs:
                require(body == inputs[key], 'input drift')
            entry = dict(origin=origin, path=key, mode=row['mode'], uid=os.geteuid(), gid=os.getegid())
            if row.get('template'):
                template = Template(body.decode())
                require(template.is_valid() and set(template.get_identifiers()) <= values.keys(),
                        'unknown template variable')
                entry.update(template_sha256=sha(body), variables_sha256=sha(encode(values)))
                body = template.substitute(values).encode()
            entry['sha256'] = sha(body)
            entries[dest], data[dest] = entry, body
    require(all(str(p) not in data for dst in data for p in Path(dst).parents), 'path collision')
    sources = {k:dict(object_format='sha256', commit=v.commit, tree=v.tree)
               for k,v in [('framework', lib), ('deployment', dep)]}
    doc = dict(format=2, sources=sources, contract=API.copy(), entries=entries,
               max_record_schema=2, site=site, lock_sha256=sha(inputs['framework.lock']))
    return doc, data


def write_tree(root, doc, data):
    root.mkdir(mode=0o700)
    for dest, body in data.items():
        child = root / relative(dest)
        child.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with child.open('xb') as f:
            f.write(body)
            f.flush()
            os.fchmod(f.fileno(), int(doc['entries'][dest]['mode'], 8))
            os.fsync(f.fileno())
    # All directories are inaccessible to other principals in the local staging tree.
    for path in sorted(root.rglob('*'), reverse=True):
        if path.is_dir():
            path.chmod(0o700)
            syncdir(path)
    save(root / MANIFEST, doc)
    verify(root, doc)


def verify(root, expected=None):
    require(stat.S_IMODE(trusted(root, True).st_mode) == 0o700, 'slot mode')
    manifest = root / MANIFEST
    doc = read(manifest)
    require(expected is None or encode(doc) == encode(expected), 'manifest drift')
    fields(doc, 'format sources contract entries max_record_schema site lock_sha256')
    integer(doc['format'], 2, 2)
    require(encode(doc['contract']) == encode(API), 'manifest schema')
    name(doc['site'])
    integer(doc['max_record_schema'], 1, 2)
    fields(doc['sources'], 'framework deployment')
    for src in doc['sources'].values():
        fields(src, 'commit tree object_format')
        require(src['object_format'] == 'sha256', 'source format')
        oid(src['commit'])
        oid(src['tree'])
    paths = {Path(MANIFEST)}
    require(stat.S_IMODE(trusted(manifest).st_mode) == 0o600, 'manifest mode')
    for dest, item in doc['entries'].items():
        rel = Path(relative(dest))
        path = root / rel
        for parent in reversed(rel.parents):
            st = trusted(root / parent, True)
            require(stat.S_IMODE(st.st_mode) == 0o700, 'directory mode')
            if parent != Path('.'):
                paths.add(parent)
        paths.add(rel)
        st = trusted(path)
        fields(item, 'origin path mode uid gid sha256', 'template_sha256 variables_sha256')
        if 'template_sha256' in item or 'variables_sha256' in item:
            oid(item.get('template_sha256'))
            oid(item.get('variables_sha256'))
        require(item['origin'] in doc['sources'] and relative(item['path'])
                and st.st_uid == item['uid'] and st.st_gid == item['gid']
                and format(stat.S_IMODE(st.st_mode), '04o') == item['mode']
                and sha(path.read_bytes()) == item['sha256'], 'file drift: '+dest)
    require(paths == {p.relative_to(root) for p in root.rglob('*')}, 'unexpected entries')
    require({'site/framework.lock', *('site/' + k for k in SITE)} <= doc['entries'].keys(),
            'incomplete site')
    raw = (root / 'site/framework.lock').read_bytes()
    fw = lock(raw)
    require(sha(raw) == doc['lock_sha256'] and all(
        fw[k] == doc['sources']['framework'][k] for k in ('tree', 'commit')), 'lock mismatch')
    require(any(d.startswith('core/') for d in doc['entries']), 'empty framework')
    settings, _, _ = config(*((root/'site'/key).read_bytes() for key in SITE))
    require(settings['site']['id'] == doc['site'], 'site mismatch')
    return doc


def guard(root, maximum):
    """Check local state and undelivered transitions before either direction of exchange."""
    def check(value):
        if isinstance(value, dict):
            if 'schema' in value and (type(value['schema']) is int or
                                      str(value['schema']).isdecimal()):
                require(int(value['schema']) <= maximum, 'incompatible state')
            elif 'schema' in value and 'current' in value:
                raise ValueError('invalid record')
            for item in value.values():
                check(item)
        elif isinstance(value, list):
            for item in value:
                check(item)
    for group in ('runtime', 'pending'):
        folder = root / group
        if not os.path.lexists(folder):
            continue
        trusted(folder, True)
        for path in folder.rglob('*'):
            require(not path.is_symlink(), 'indirect state')
            if path.suffix == '.json':
                doc = read(path)
                # Only journals and queues own transition markers, never nested metrics.
                if (group == 'pending' or 'inflight' in doc or 'confirmed' in doc
                        or isinstance(doc.get('active'),dict) and 'current' in doc['active']
                        or path.name.startswith('local-')):
                    require(not any(doc.get(k) for k in ('inflight', 'pending', 'delivery')),
                            'unfinished work')
                check(doc)


def exchange(stage, live):
    """The two generations move together. No second rename for the previous one."""
    require(stage.parent == live.parent, 'same directory required')
    if live.exists():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.renameat2(-100, os.fsencode(stage), -100, os.fsencode(live), 2):
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
    else:
        stage.rename(live)


def inspect(live):
    require(stat.S_IMODE(trusted(live, True).st_mode) == 0o700, 'slot container mode')
    require(stat.S_IMODE(trusted(live/'index.json').st_mode) == 0o600, 'index mode')
    index = read(live / 'index.json')
    fields(index, 'current', 'previous')
    require({p.name for p in live.iterdir()} == set(index) | {'index.json'}, 'slot inventory')
    result = {}
    for slot, digest in index.items():
        result[slot] = verify(live / slot)
        require(sha(encode(result[slot])) == digest, 'damaged snapshot')
    return result


def snapshot(src, dest, doc):
    write_tree(dest, doc, {key:(src/key).read_bytes() for key in doc['entries']})


def change(root, candidate=None):
    """Omit candidate for rollback. Root must be an existing dedicated private directory."""
    require(root.is_absolute() and root != Path('/') and root.resolve(strict=True) == root
            and stat.S_IMODE(trusted(root, True).st_mode) == 0o700, 'unsafe prefix')
    with exclusive(root):
        live = root / 'slots'
        old = inspect(live) if os.path.lexists(live) else {}
        if candidate is None:
            require('previous' in old, 'no verified rollback point')
            target = old['previous']
        else:
            target, data = candidate
            if old.get('current') == target:
                return 'unchanged'
        if old:
            require(target['site'] == old['current']['site'], 'site mismatch')
        guard(root, target['max_record_schema'])
        with tempfile.TemporaryDirectory(prefix='.stage-', dir=root) as tmp:
            stage = Path(tmp)
            if candidate is None:
                snapshot(live / 'previous', stage / 'current', target)
            else:
                write_tree(stage / 'current', target, data)
            index = {'current':sha(encode(target))}
            if old:
                snapshot(live / 'current', stage / 'previous', old['current'])
                index['previous'] = sha(encode(old['current']))
            save(stage / 'index.json', index)
            inspect(stage)
            if old:
                require(inspect(live) == old, 'concurrent change')
            guard(root, target['max_record_schema'])
            exchange(stage, live)
            try:
                syncdir(root)
                require(inspect(live)['current'] == target, 'activation mismatch')
            except BaseException:
                if old:
                    exchange(stage, live)
                else:
                    live.rename(root / (stage.name + '-failed'))
                syncdir(root)
                raise
        return 'installed' if candidate else 'restored'
