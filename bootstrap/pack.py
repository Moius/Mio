"""Prepare a local distribution from two independently approved tool packages."""
from pathlib import Path
import argparse
import hashlib
import re
import shutil
import zipfile

def pack(out, python, git):
    out.mkdir(mode=0o700)
    src = Path(__file__).resolve().parent
    shutil.copyfile(src/'bootstrap.sh',out/'bootstrap.sh')
    with zipfile.ZipFile(out/'stage.pyz','w') as archive:
        for path in sorted((src.parent/'core').glob('*.py')):
            archive.writestr(zipfile.ZipInfo('core/'+path.name),path.read_bytes())
        archive.writestr(zipfile.ZipInfo('__main__.py'),(src/'stage.py').read_bytes())
    rows = []
    for key, (version,path) in [('python',python),('git',git),('stage',('1',out/'stage.pyz'))]:
        if key!='stage':
            if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:\+[0-9A-Za-z.-]+)?',version):
                raise ValueError('bad version')
            path = shutil.copyfile(path,out/(key+'.tar.gz'))
        with Path(path).open('rb') as f:
            rows.append(f'{hashlib.file_digest(f,"sha256").hexdigest()} {Path(path).name} {version}\n')
    (out/'bootstrap.lock').write_text(''.join(rows))

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('out',type=Path)
    for tool in ('python','git'):
        parser.add_argument('--'+tool,nargs=2,required=True,metavar=('VERSION','ARCHIVE'))
    pack(**vars(parser.parse_args()))
