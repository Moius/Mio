"""Only the committed operation map may select a writer."""
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.stage2 import Stage
from core.hooks import HookFailure, HookTimeout


def main(args):
    try:
        root,generation,op,key=args
        if op!='run':
            raise ValueError
        Stage(Path(root)).run(generation,key)
    except HookTimeout:
        sys.exit('hook execution timeout')
    except HookFailure as error:
        message=str(error)
        if message in ('hook receipt declined','hook receipt invalid','hook execution I/O failure') or \
                re.fullmatch(r'hook execution exit -?[0-9]{1,3}',message):
            sys.exit(message)
        sys.exit('Operation denied or failed')
    except Exception:
        sys.exit('Operation denied or failed')


if __name__=='__main__':
    main(sys.argv[1:])
