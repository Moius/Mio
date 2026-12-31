"""Bind a resource to the locally installed hooks. No provider-specific data."""
from pathlib import Path
import tempfile

from . import hooks, installer
from .contracts import config, fields, name, oid
from .state import LIMIT, decode, read, require, trusted
from .sources import sha
from .release import Records


class Binding:
    def __init__(self, root, work, resource):
        self.root,self.work,self.key=root,work,name(resource)
        self.manifest=installer.verify(root)
        trusted(work,True)
        _,res,_=config(*((root/'site'/key).read_bytes() for key in installer.SITE))
        self.resource=res['resources'][resource]
        self.specs={kind:res['hooks'][key] for kind,key in self.resource['hooks'].items()}

    def call(self, kind, **context):
        spec=self.specs[kind]
        executable_digest=self.manifest['entries'][spec['executable']]['sha256']
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            reply=hooks.invoke(self.root,spec,executable_digest,self.key,Path(tmp),context)
            require(reply['status']=='ok','hook did not accept')
            result=reply['result']
            if kind=='build':
                path=Path(tmp)/'reply.json'
                require(trusted(path).st_size<=LIMIT,'oversize record')
                raw=path.read_bytes()
                record=decode(raw)
                require(sha(raw)==result['evidence']['sha256']
                        and all(record.get(k)==result['artifact'][k] for k in ('image_id','platform')),
                        'unverified build record')
                return record
            if kind=='action' and 'evidence' in result:
                require(result['evidence']=='reply.json','unexpected proof')
                return read(Path(tmp)/'reply.json')
            return result


class BoundRecords(Records):
    def __init__(self,binding):
        super().__init__(binding.key)
        self.call=binding.call

    def validate(self,doc):
        super().validate(doc)
        self.call('action',op='validate',record=doc)
        return doc

    def change(self,before,after):
        super().change(before,after)
        self.call('action',op='validate',before=before,record=after)


class HookHost:
    def __init__(self,binding):
        policy=binding.resource.get('policy',{})
        require(policy.get('automatic_rollback') is True and not policy.get('confirmation'),
                'resource requires standalone handling')
        self.call=binding.call

    def prepare(self,old,new):
        self.call('preflight',before=old,target=new)

    def apply(self,target):
        self.call('action',op='apply',target=target)

    def verify(self,target):
        self.call('verify',target=target)

    def restore(self,old,attempt):
        self.call('action',op='restore',before=old,target=attempt)


class HookRemote:
    def __init__(self,binding):
        self.binding=binding

    def get(self,key):
        doc=self.binding.call('action',op='get',key=name(key))
        if doc=={'missing':True}:
            raise FileNotFoundError(key)
        fields(doc,'record token')
        return doc['record'],oid(doc['token'])

    def put(self,key,token,target):
        proof=self.binding.call('action',op='put',key=name(key),token=None if token is None else oid(token),target=target)
        fields(proof,'commit')
        return oid(proof['commit'])
