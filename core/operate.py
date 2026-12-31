"""Only the committed operation map may select a writer."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core.stage2 import Stage

if __name__=='__main__':
    try:
        root,generation,op,key=sys.argv[1:]
        if op!='run':
            raise ValueError
        Stage(Path(root)).run(generation,key)
    except Exception:
        sys.exit('Operation denied or failed')
