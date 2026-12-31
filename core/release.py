"""One transition per lock. Accept locally before attempting delivery."""
import datetime as dt
import os
import uuid
from .contracts import fields, integer, matches, name
from .state import encode, exclusive, read, require, save, trusted


class DeliveryPending(RuntimeError):
    pass


def image(item):
    fields(item, 'image version platform image_id deployed_at',
           'repo_digest platform_digest package_sha256 build_commit upstream_commit source_tag candidate_commit')
    matches(item['image_id'],r'sha256:[a-f0-9]{64}')
    matches(item['platform'],r'[a-z0-9_]+/[a-z0-9_]+(?:/[a-z0-9_]+)?')
    matches(item['image'],r'[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,254}')
    matches(item['version'],r'[^\s\x00-\x1f]{1,255}')
    if item.get('repo_digest') is not None:
        matches(item['repo_digest'],r'[a-z0-9][a-z0-9_.:/-]*@sha256:[a-f0-9]{64}')
        require(item['repo_digest'].split('@')[0]==item['image'], 'wrong repository')
    for key in ('build_commit','package_sha256','candidate_commit'):
        if item.get(key) is not None:
            matches(item[key],r'[0-9a-f]{64}')
    if item.get('upstream_commit') is not None:
        matches(item['upstream_commit'],r'[a-f0-9]{40}(?:[a-f0-9]{24})?')
    if item.get('platform_digest') is not None:
        matches(item['platform_digest'],r'sha256:[a-f0-9]{64}')
    if item.get('source_tag') is not None:
        matches(item['source_tag'],r'[^\s\x00-\x1f]{1,255}')
    if item['deployed_at'] is not None:
        stamp(item['deployed_at'])
    return item['image_id']


def stamp(value):
    matches(value,r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00')
    dt.datetime.fromisoformat(value)


def event(action):
    now=dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')
    return dict(id=uuid.uuid4().hex,action=action,observed_at=now)


class Records:
    def __init__(self, resource, identity=image):
        self.resource = name(resource)
        self.identity = identity

    def validate(self, doc):
        fields(doc,'schema service current previous event')
        integer(doc['schema'],1,2)
        require(doc['service']==self.resource,'wrong resource')
        op=doc['event']
        fields(op,'id action observed_at')
        matches(op['id'],r'[a-f0-9]{32}')
        stamp(op['observed_at'])
        require(op['action'] in ('baseline','update','rollback','downgrade','rescue'),'event')
        cur,prev=doc['current'],doc['previous']
        identity=self.identity(cur)
        if prev is not None:
            require(self.identity(prev)!=identity, 'duplicate release')
        if doc['schema']==1:
            require(all('source_tag' not in x for x in (cur,prev) if x), 'legacy format')
        if op['action']!='baseline':
            require(prev is not None and cur['deployed_at']==op['observed_at'],'event evidence')
        return doc

    def change(self, before, after):
        self.validate(before)
        self.validate(after)
        action=after['event']['action']
        require(action!='baseline' and after['event']['id']!=before['event']['id']
                and after['schema']>=before['schema']
                and encode(after['previous'])==encode(before['current']),'history mismatch')
        if action=='rollback':
            prior=before['previous']
            require(prior is not None and encode(after['current'])==encode(
                    dict(prior,deployed_at=after['event']['observed_at'])),'rollback mismatch')

    def next(self, before, candidate=None, action='update'):
        self.validate(before)
        require(action in ('update','downgrade','rescue'),'invalid action')
        target=before['previous'] if candidate is None else candidate
        require(target is not None,'no previous release')
        op=event('rollback' if candidate is None else action)
        after=dict(before, schema=2, previous=before['current'],event=op,
                   current=dict(target,deployed_at=op['observed_at']))
        self.change(before,after)
        return after


class Release:
    def __init__(self, prefix, records, host, submit):
        self.root, self.rules, self.host, self.submit = prefix, records, host, submit
        folder=prefix/'runtime'/records.resource
        for path in (prefix,folder.parent,folder):
            path.mkdir(mode=0o700,exist_ok=True)
            trusted(path,True)
        self.path=folder/'state.json'

    def initialize(self, active):
        with exclusive(self.root):
            require(not os.path.lexists(self.path),'already initialized')
            self.rules.validate(active)
            self.host.verify(active['current'])
            save(self.path,dict(active=active,inflight=None,delivery=None))

    def state(self):
        doc=read(self.path)
        fields(doc,'active inflight delivery')
        self.rules.validate(doc['active'])
        if doc['inflight'] is not None:
            require(doc['delivery'] is None,'conflicting work')
            self.rules.identity(doc['inflight'])
        if doc['delivery'] is not None:
            self.rules.change(doc['delivery'],doc['active'])
        return doc

    def _deliver(self, doc):
        if doc['delivery'] is not None:
            try:
                self.submit(doc['delivery'],doc['active'])
            except Exception:
                raise DeliveryPending('accepted locally, retry delivery') from None
            save(self.path,dict(doc,delivery=None))

    def deliver(self):
        with exclusive(self.root):
            self._deliver(self.state())

    def _recover(self, doc):
        require(doc['inflight'] is not None,'nothing interrupted')
        old=doc['active']['current']
        self.host.restore(old,doc['inflight'])
        self.host.verify(old)
        save(self.path,dict(doc,inflight=None))

    def recover(self):
        with exclusive(self.root):
            self._recover(self.state())

    def change(self, candidate=None, action='update'):
        with exclusive(self.root):
            doc=self.state()
            require(doc['delivery'] is None and doc['inflight'] is None,'finish prior work')
            before=doc['active']
            old=before['current']
            if candidate is not None and hasattr(self.host,'validate_image'):
                self.host.validate_image(candidate)
            self.host.verify(old)
            if candidate is not None and self.rules.identity(old)==self.rules.identity(candidate):
                return before
            after=self.rules.next(before,candidate,action)
            target=after['current']
            self.host.prepare(old,target)
            save(self.path,dict(doc,inflight=target))
            try:
                self.host.apply(target)
                self.host.verify(target)
            except Exception:
                self._recover(self.state())
                raise
            accepted=dict(active=after,inflight=None,delivery=before)
            save(self.path,accepted)
            self._deliver(accepted)
            return after
