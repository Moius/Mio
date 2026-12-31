"""Use committed settings and digests for every on-host extension."""
from contextlib import contextmanager
from pathlib import Path
import tempfile

from . import hooks,installer
from .contracts import config
from .state import require,trusted


class Local:
    def __init__(self,root,work):
        self.manifest=installer.verify(root)
        self.root,self.work=root,work
        trusted(work,True)
        self.site,self.resources,self.monitor=config(*((root/'site'/key).read_bytes() for key in installer.SITE))

    def invoke(self,ref,key,context,folder):
        spec=self.resources['hooks'][ref]
        digest=self.manifest['entries'][spec['executable']]['sha256']
        result=hooks.invoke(self.root,spec,digest,key,folder,context)
        require(result['status']=='ok','hook rejected')
        return result['result']

    def probe(self,ref,key):
        require(self.resources['hooks'][ref]['kind']=='probe','probe required')
        with tempfile.TemporaryDirectory(dir=self.work) as d:
            return self.invoke(ref,key,{},Path(d))

    @contextmanager
    def collect(self,key,job):
        # Consume within the lifetime of the private, short-lived plaintext tree.
        ref=job['hook']
        kind=self.resources['hooks'][ref]['kind']
        require(kind==('collect' if job['destinations'] else 'action'),'wrong binding')
        with tempfile.TemporaryDirectory(dir=self.work) as d:
            result=self.invoke(ref,key,{},Path(d))
            if kind=='action':
                yield True
                return
            folder=Path(d)/result['directory']
            require(folder.resolve()==folder,'indirect data')
            trusted(folder,True)
            count=size=0
            for file in folder.rglob('*'):
                if file.is_dir():
                    trusted(file,True)
                else:
                    size+=trusted(file).st_size
                    count+=1
            require(count and (count,size)==(result['items'],result['bytes']),'collection changed')
            yield folder,result['manifest']
