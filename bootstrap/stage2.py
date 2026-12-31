"""Plan-bound staging. Root is a dedicated directory, not the live system root."""
import argparse
import json
import os
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core import debian, installer, infra, stage1, stage2
from core.state import read, require


def prepare(engine,args,detect=stage1.detect):
    base=args.base
    plan=read(args.checkpoint)
    facts=detect(base)
    acquired=read(base/'acquired.json')
    require(acquired['deployment']['commit']==args.revision,'unexpected deployment')
    git=infra.Tool(base,'git')
    binary=git.verify(git.status()['current'])
    os.environ['PATH']=str(binary.parent)+':/usr/bin:/bin'
    pair=installer.plan(base/'framework',base/'deployment',args.revision,plan['site'],args.repository)
    for key,source in pair[0]['sources'].items():
        require(all(acquired[key][k]==source[k] for k in ('commit','tree')),'unexpected tree')
    apt=None
    if args.metadata:
        folder=args.metadata
        apt=dict(architecture=args.architecture,roots=args.roots,installed=[],
                 key=(folder/'docker.asc').read_bytes(),release=(folder/'InRelease').read_bytes(),
                 packages=(folder/'Packages.gz').read_bytes())
    # Inspect before installing missing dependencies. Tool inputs are separately pinned.
    settings={k:pair[1]['site/'+k] for k in installer.SITE}
    stage1.preview('resume',settings,facts,prior=plan)
    if apt:
        debian.repository(args.target,facts,apt)
    stage2.tools(base,args.package)
    return engine.prepare(pair,plan,facts,base,target=args.target,apt=apt,source=args.source_receipt)


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('prefix',type=Path)
    sub=parser.add_subparsers(dest='operation',required=True)
    stage=sub.add_parser('prepare')
    for key in ('base','checkpoint'):
        stage.add_argument('--'+key,type=Path,required=True)
    for key in ('revision','repository'):
        stage.add_argument('--'+key,required=True)
    stage.add_argument('--package',nargs=4,action='append',default=[])
    stage.add_argument('--target',type=Path)
    stage.add_argument('--source-receipt',type=Path)
    stage.add_argument('--metadata',type=Path)
    stage.add_argument('--architecture')
    stage.add_argument('--roots',nargs=2)
    sub.add_parser('check')
    sub.add_parser('rollback')
    restore=sub.add_parser('restore')
    restore.add_argument('task')
    restore.add_argument('--source-receipt',type=Path,required=True)
    sub.add_parser('reconcile')
    sub.add_parser('stop')
    sub.add_parser('takeover')
    args=parser.parse_args()
    engine=stage2.Stage(args.prefix)
    op=args.operation
    if op=='prepare':
        print(prepare(engine,args))
    elif op=='check':
        print(json.dumps(engine.status(),indent=2))
    elif op=='rollback':
        print(engine.rollback())
    else:
        require(sys.stdin.isatty(),'interactive confirmation required')
        row=engine.selection()
        ticket=row['id']
        def confirm(value):
            return input('Type exactly "'+value+'": ')
        if op=='restore':
            print('Source receipt',engine.inspect()['source'])
            engine.recover(args.task,confirm('restore '+ticket+' '+args.task),args.source_receipt)
        elif op=='reconcile':
            engine.reconcile(confirm('verified-discard '+ticket+' '+row['running']))
        elif op=='stop':
            engine.stop(confirm('stopped '+ticket))
        else:
            stopped=confirm('previous writers stopped')=='previous writers stopped'
            def ready(doc):
                if doc['repository']:
                    facts=stage1.detect()
                    if not (facts['docker'] and facts['compose']):
                        return False
                return confirm('verified target '+ticket)=='verified target '+ticket
            engine.takeover(confirm('takeover '+ticket+' '+row['nonce']),old_stopped=stopped,ready=ready)


if __name__=='__main__':
    try:
        main()
    except Exception as error:
        sys.exit('Staging stopped ('+type(error).__name__+')')
