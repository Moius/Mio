"""Image-only Compose adapter. All subsequent starts must use the same override."""
import subprocess
import time
from .contracts import integer, matches
from .release import image
from .state import require, save, trusted


def run(cmd):
    proc=subprocess.run(cmd,capture_output=True,stdin=subprocess.DEVNULL,timeout=600)
    require(proc.returncode==0,'container command failed')
    return proc.stdout.decode().strip()


class Compose:
    def __init__(self, project, service, base, override, grace, runner=run, *,
                 verification='health', probe=None):
        require(verification in ('running','health','hook') and
                (callable(probe) if verification=='hook' else probe is None),'verification policy')
        self.verification,self.probe=verification,probe
        self.service=matches(service,r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*')
        self.project=matches(project,r'[a-z0-9][a-z0-9_-]*')
        integer(grace,1,3600)
        self.grace,self.run,self.override=grace,runner,override
        require(base.is_absolute() and override.is_absolute() and base!=override
                and base.resolve()==base and override.resolve()==override,'unsafe Compose paths')
        trusted(base)
        trusted(override.parent,True)
        self.cli=['docker','compose','--project-name',project,'-f',str(base)]

    @classmethod
    def from_binding(cls, binding, project, base, override, grace, runner=run):
        resource=binding.resource
        require(resource['kind']=='compose','expected compose resource')
        def check(target):
            binding.call('verify',target=target)
            return True
        probe=check if 'verify' in resource['hooks'] else None
        mode=resource.get('policy',{}).get('verification','hook' if probe else 'health')
        return cls(project,resource['service'],base,override,grace,runner,
                   verification=mode,probe=probe)

    def observed(self):
        ids=self.run(self.cli+['ps','--all','-q',self.service]).splitlines()
        require(len(ids)<=1,'ambiguous instance')
        if not ids:
            return None
        cid=matches(ids[0],r'[0-9a-f]{12,64}')
        fmt='{{.Image}} {{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'
        iid,live,health=self.run(['docker','inspect','--type=container','-f',fmt,cid]).split()
        return iid,live,health,cid

    def pin(self,item):
        iid=image(item)
        label=f'retain-{self.project}-{self.service.lower()}:{iid[7:]}'
        self.run(['docker','image','tag',iid,label])
        for ref in dict.fromkeys((label,item.get('repo_digest') or label)):
            check=self.run(['docker','image','inspect','-f','{{.Id}} {{.Os}}/{{.Architecture}}',ref])
            require(check==iid+' '+item['platform'],'image drift')
        return item.get('repo_digest') or label

    def pull(self,current,record):
        self.verify(current)
        self.pin(current)
        image(record)
        require(record.get('repo_digest'),'digest required')
        self.run(['docker','pull','--platform',record['platform'],record['repo_digest']])
        self.pin(record)

    def verify(self,item):
        for _ in range(31):
            found=self.observed()
            require(found and found[:2]==(image(item),'true'),'unexpected container')
            if found[2] in ('healthy','none'):
                # An existing Docker check is authoritative in every mode.
                require(found[2]=='healthy' or self.verification!='health','health check required')
                if self.probe is not None:
                    require(self.probe(item) is True,'probe failed')
                require(found==self.observed(),'concurrent change')
                return
            require(found[2]=='starting','unhealthy')
            time.sleep(2)
        raise TimeoutError('health timeout')

    def prepare(self,old,new):
        self.pin(old)
        self.pin(new)
        self.verify(old)

    def apply(self,target):
        ref=self.pin(target)
        save(self.override,{'services':{self.service:{'image':ref}}})
        cmd=self.cli+['-f',str(self.override)]
        self.run(cmd+['config','--quiet'])
        self.run(cmd+['up','--detach','--no-deps','--no-build','--pull','never',
                      '--timeout',str(self.grace),self.service])

    def restore(self,old,attempt):
        found=self.observed()
        require(found is None or found[0] in (image(old),image(attempt)),'unrelated instance')
        self.apply(old)
