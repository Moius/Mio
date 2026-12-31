"""One reviewed executable, one input object and one bounded reply."""
import hashlib
import os
import pwd
import selectors
import signal
import sys
import subprocess as sp
import tempfile
import time
import uuid

from .contracts import fields, hook, integer, name, oid, relative
from .state import decode, encode, require, trusted

MAX = 65536
NS = ['/usr/bin/unshare', '-n', '--']


class ProcessExit(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__('process exit %d' % code)


class HookFailure(ValueError):
    """Only fixed messages and numerical exit codes may cross the CLI boundary."""


class HookTimeout(TimeoutError):
    pass


def available():
    try:
        return sp.run(NS + ['/usr/bin/true'], stdin=sp.DEVNULL, stdout=sp.DEVNULL,
                      stderr=sp.DEVNULL, timeout=3).returncode == 0
    except (OSError, sp.TimeoutExpired):
        return False


def receipt(raw, request_id, operation):
    require(len(raw) <= MAX, 'large reply')
    doc = decode(raw)
    fields(doc, 'protocol request_id status result', 'code')
    integer(doc['protocol'], 1, 1)
    require(doc['request_id'] == request_id, 'unrelated reply')
    require(doc['status'] in ('ok', 'warning', 'blocked', 'error'), 'invalid status')
    if 'code' in doc:
        name(doc['code'])
    result = doc['result']
    require(type(result) is dict, 'invalid result')
    if doc['status'] in ('blocked', 'error'):
        raise HookFailure('hook receipt declined')
    if operation == 'build':
        fields(result, 'artifact evidence')
        artifact = result['artifact']
        fields(artifact, 'kind image_id platform')
        require(artifact['kind'] == 'oci-image' and type(artifact['image_id']) is str
                and artifact['image_id'].startswith('sha256:'),
                'invalid image')
        oid(artifact['image_id'][7:])
        relative(artifact['platform'])
        fields(result['evidence'], 'sha256')
        oid(result['evidence']['sha256'])
    elif operation == 'collect':
        fields(result, 'directory manifest items bytes')
        for k in ('directory', 'manifest'):
            relative(result[k])
        for k in ('items', 'bytes'):
            integer(result[k], 0, 2**63 - 1)
    elif operation == 'probe':
        fields(result, 'state code metrics')
        name(result['code'])
        require(result['state'] in ('ok','info','unknown','warning','critical')
                and type(result['metrics']) is dict, 'probe')
        for k, v in result['metrics'].items():
            name(k)
            require(type(v) in (float, int, str), 'metric')
    else:
        fields(result, '', 'evidence')
        if 'evidence' in result:
            relative(result['evidence'])
    return doc


def stream(command, work, env, inp, timeout, consume):
    """Bound a process group and consume output without retaining stderr or arguments."""
    end = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector, sp.Popen(
            command, cwd=work, env=env, stdin=inp, stdout=sp.PIPE, stderr=sp.DEVNULL,
            start_new_session=True, umask=0o077) as child:
        try:
            selector.register(child.stdout, selectors.EVENT_READ)
            while True:
                left = end - time.monotonic()
                if left <= 0 or not selector.select(left):
                    raise TimeoutError('process deadline')
                block = os.read(child.stdout.fileno(), 65536)
                if not block:
                    break
                consume(block)
            try:
                code = child.wait(timeout=max(0, end-time.monotonic()))
            except sp.TimeoutExpired:
                raise TimeoutError('process deadline') from None
            if code:
                raise ProcessExit(code)
        finally:
            if child.returncode is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def exchange(command, work, data, timeout):
    out = bytearray()
    def consume(block):
        if len(out)+len(block) > MAX:
            raise HookFailure('hook receipt invalid')
        out.extend(block)
    with tempfile.TemporaryFile(dir=work) as inp:
        inp.write(data)
        inp.seek(0)
        stream(command, work, {'PATH':'/usr/bin:/bin', 'LC_ALL':'C.UTF-8'},
               inp, timeout, consume)
    return bytes(out)


def invoke(root, spec, digest, resource, work, context):
    hook(spec)
    name(resource)
    require(type(context) is dict, 'context')
    for folder in (root, work):
        require(folder.resolve(strict=True) == folder, 'indirect directory')
        trusted(folder, True)
    target = root / spec['executable']
    for folder in target.parents:
        trusted(folder, True)
        if folder == root:
            break
    st = trusted(target)
    require(st.st_mode & 0o100 and hashlib.sha256(target.read_bytes()).hexdigest() == oid(digest),
            'unverified executable')
    # The caller selects its own identity before launch. Never elevate or silently substitute.
    require(pwd.getpwuid(os.geteuid()).pw_name == spec['run_as'], 'wrong principal')
    prefix = []
    if not spec['network']:
        require(available(), 'network isolation unavailable')
        prefix = NS
    rid = uuid.uuid4().hex
    data = encode(dict(protocol=1, request_id=rid, operation=spec['kind'], resource=resource,
                       work_dir=str(work), context=context))
    require(len(data) <= MAX, 'large request')
    if spec.get('interpreter')=='python':
        prefix=[*prefix, sys.executable, '-IBS']
    try:
        raw = exchange([*prefix, str(target)], work, data, spec['timeout_seconds'])
    except TimeoutError:
        raise HookTimeout('hook execution timeout') from None
    except ProcessExit as error:
        raise HookFailure('hook execution exit %d' % error.code) from None
    except OSError:
        raise HookFailure('hook execution I/O failure') from None
    try:
        return receipt(raw, rid, spec['kind'])
    except HookFailure:
        raise
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        raise HookFailure('hook receipt invalid') from None
