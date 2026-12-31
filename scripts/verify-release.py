"""Verify only exact SDK release assets and immutable publication metadata."""
import hashlib
import json
from pathlib import Path
import os
import sys


def validate(data,stage,tag,files,commit):
    if stage not in {'draft','published'}:raise ValueError('Unknown release stage')
    if data.get('tag_name')!=tag:raise ValueError('Unexpected release tag')
    if data.get('target_commitish')!=commit:raise ValueError('Release target mismatch')
    if data.get('draft')!=(stage=='draft'):raise ValueError('Unexpected draft state')
    if data.get('prerelease') is not True:raise ValueError('SDK payload must remain a prerelease')
    if stage=='published' and data.get('immutable') is not True:raise ValueError('Published SDK release is not immutable')
    assets=data.get('assets',[])
    if len(assets)!=len(files) or {x['name'] for x in assets}!=set(files):raise ValueError('Unexpected/missing/duplicate release asset')
    for asset in assets:
        expected=files[asset['name']]
        if asset.get('state')!='uploaded':raise ValueError('Asset upload incomplete')
        if asset.get('digest')!='sha256:'+expected['sha256']:raise ValueError('Server asset digest differs from logged local file')
        if asset.get('size')!=expected['bytes']:raise ValueError('Asset size mismatch')
    return {'passed':True,'stage':stage,'tag':tag,'assetCount':len(assets),'immutable':data.get('immutable',False)}


if __name__=='__main__':
    file,stage,tag=sys.argv[1:]
    names=['sdk-'+os.environ['PLATFORM']+'-'+os.environ['GITHUB_RUN_ID']+'.tar.gz','SDK-ARCHIVE-SHA256.txt']
    files={name:{'sha256':hashlib.sha256(Path(name).read_bytes()).hexdigest(),'bytes':Path(name).stat().st_size} for name in names}
    print(json.dumps(validate(json.loads(Path(file).read_text()),stage,tag,files,os.environ['GITHUB_SHA']),indent=2))
