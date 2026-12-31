"""One atomic schedule index with immutable receipt pages for large inventories."""
import hashlib
from pathlib import Path
from typing import NotRequired, TypedDict

from .contracts import oid
from .state import LIMIT, encode, read, require, save


class Point(TypedDict):
    id: str
    task: str
    host: str
    day: str
    proof: dict
    size: int
    source: str
    targets: list[str]
    sent: dict[str,str]


class Schedule(TypedDict):
    schema: int
    host: str
    repositories: dict[str,str]
    points: list[Point]
    faults: dict[str,str]
    slots: dict[str,str]
    retry: dict[str,dict[str,int]]
    running: str | None
    direct: NotRequired[list[dict]]
    fallback: NotRequired[list[dict]]
    check_due: NotRequired[str]


GROUPS=('points','direct','fallback')
PAGE=LIMIT//8


def _path(index,key):
    return index.with_name('receipts-'+oid(key)+'.json')


def _read(index,key):
    doc=read(_path(index,key))
    require(hashlib.sha256(encode(doc)).hexdigest()==key,'receipt page mismatch')
    return doc


def load(index: Path) -> Schedule:
    doc=read(index)
    require(type(doc.get('schema')) is int and doc['schema']==1,
            'unsupported schedule, review repository evidence before continuing')
    for group,keys in doc.pop('pages',{}).items():
        require(group in GROUPS and len(set(keys))==len(keys),'invalid receipt index')
        rows=[]
        for key in keys:
            rows.extend(_read(index,key)[group])
        doc[group]=rows+doc[group]
    return doc


def _write(index,group,rows):
    page={group:rows}
    key=hashlib.sha256(encode(page)).hexdigest()
    if _path(index,key).exists():
        _read(index,key)
    else:
        save(_path(index,key),page)
    return key


def commit(index: Path, state: Schedule) -> None:
    """The caller holds the schedule lock. Publish pages before switching the index."""
    doc=dict(state)
    prior=read(index).get('pages',{}) if index.exists() else {}
    pages={}
    if prior or len(encode(doc))>PAGE:
        for group in GROUPS:
            rows=[]
            size=0
            for row in state.get(group,[]):
                rows.append(row)
                size+=len(encode(row))
                if size>=PAGE:
                    pages.setdefault(group,[]).append(_write(index,group,rows))
                    rows=[]
                    size=0
            if group in pages:
                doc[group]=rows
        if pages:
            doc['pages']=pages
    save(index,doc)
    # Only superseded local metadata, never repository data or unrecognized files.
    for group,keys in prior.items():
        for key in set(keys)-set(pages.get(group,[])):
            _path(index,key).unlink(missing_ok=True)
