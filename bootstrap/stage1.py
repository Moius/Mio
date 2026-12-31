"""Plan only. No package installation, Git invocation or system writes."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core import stage1 as stage
from core.state import read, require, save


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('mode',choices=stage.MODES)
    parser.add_argument('--target',type=Path,required=True)
    parser.add_argument('--tools',type=Path)
    parser.add_argument('--site')
    parser.add_argument('--zone')
    parser.add_argument('--checkpoint',type=Path)
    parser.add_argument('--inventory',action='store_true')
    args=parser.parse_args()
    facts=stage.detect(args.tools)
    path=args.target.absolute()
    previous=None
    if args.checkpoint:
        require(args.mode!='inspect' and args.checkpoint.is_absolute() and
                args.checkpoint.resolve()==args.checkpoint and args.checkpoint!=path and path not in args.checkpoint.parents
                and all(not (parent/'.git').exists() for parent in args.checkpoint.parents),
                'checkpoint must be outside any checkout and target')
        if args.mode=='resume':
            previous=read(args.checkpoint)
        else:
            require(not args.checkpoint.exists(),'checkpoint exists')
    create=args.mode=='new' or (previous and previous.get('mode')=='new' and not path.exists())
    if create or (args.mode=='inspect' and not path.exists()):
        require(args.site and args.zone,'site and zone required')
        require(not path.exists() and not path.is_symlink(),'existing target')
        settings=stage.blank(args.site,args.zone)
    else:
        settings=stage.inputs(path)
    result=stage.preview(args.mode,settings,facts,prior=previous)
    if args.checkpoint and previous is None:
        save(args.checkpoint,result)
    if create:
        stage.write_blank(path,args.site,args.zone)
    if args.inventory:
        result['inventory']=facts
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    try:
        main()
    except Exception as error:
        sys.exit('Planning stopped ('+type(error).__name__+')')
