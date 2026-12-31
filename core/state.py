"""Small durable records and non-blocking file locks."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

LIMIT = 4 << 20


def require(ok, message):
    if not ok:
        raise ValueError(message)


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False) + '\n').encode()


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), 'duplicate key')
        return result

    require(len(raw) <= LIMIT, 'oversize record')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    require(isinstance(obj, dict) and len(encode(obj)) <= LIMIT, 'expected object')
    return obj


def trusted(path, directory=False):
    st = path.lstat()
    kind = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    require(kind and st.st_uid == os.geteuid() and not st.st_mode & 0o7022,
            'unsafe type, link, owner or mode')
    return st


def read(path):
    require(trusted(path).st_size <= LIMIT, 'oversize record')
    return decode(path.read_bytes())


def syncdir(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, doc):
    data = encode(doc)
    require(isinstance(doc, dict) and len(data) <= LIMIT, 'invalid record')
    trusted(path.parent, True)
    if os.path.lexists(path):
        trusted(path)
    f = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(f.name, path)
        syncdir(path.parent)
    finally:
        Path(f.name).unlink(missing_ok=True)


def exclusive(directory):
    return lock(directory)


@contextmanager
def lock(directory, *, shared=False, filename='.lock'):
    trusted(directory, True)
    require(filename and '/' not in filename,'invalid lock name')
    fd = os.open(directory / filename, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1 and not info.st_mode & 0o077, 'unsafe lock')
        fcntl.flock(fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)
