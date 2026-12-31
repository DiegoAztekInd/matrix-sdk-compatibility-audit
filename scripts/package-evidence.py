"""Package only public SDK output with hashes, dependency inventory and provenance."""
import datetime
import hashlib
import json
import os
import pathlib
import sys
import tarfile
import tomllib
import urllib.parse
import uuid

platform=sys.argv[1]
assert platform in {'ios','android'}
root=pathlib.Path('out')
frameworks=list(root.rglob('*.xcframework'))
assert len(frameworks)==(1 if platform=='ios' else 0), 'Exactly one canonical iOS XCFramework; none in Android payload'
sha=lambda p:hashlib.file_digest(p.open('rb'),'sha256').hexdigest()
pins=json.loads(pathlib.Path('review/sdk-compile-pins.json').read_text())
components=[]
labels=['sdk','generator']
if platform=='android':labels.append('cargo-ndk-tool')
for label in labels:
    metadata=json.loads((root/f'metadata/{label}-cargo-metadata.json').read_text())
    lock=tomllib.loads((root/f'metadata/{label}.Cargo.lock').read_text())
    locked={(p['name'],p['version'],p.get('source')):p for p in lock['package']}
    for p in metadata['packages']:
        identity=f"{label}:{p['id']}"
        item={'type':'library','bom-ref':identity,'name':p['name'],'version':p['version'],
              'purl':'pkg:cargo/'+urllib.parse.quote(p['name'],safe='')+'@'+p['version'],
              'properties':[{'name':'inventory:scope','value':label+'-declared-workspace-and-build-dependencies'}]}
        if p.get('license'):item['licenses']=[{'expression':p['license']}]
        original=locked.get((p['name'],p['version'],p.get('source')))
        if original and original.get('checksum'):
            item['hashes']=[{'alg':'SHA-256','content':original['checksum']}]
        if p.get('source'):item['properties'].append({'name':'cargo:source','value':p['source']})
        components.append(item)
runtime=json.loads(pathlib.Path('generator/typescript/package-lock.json').read_text())
for path,p in runtime['packages'].items():
    if not path:continue
    name=path.removeprefix('node_modules/')
    components.append({'type':'library','bom-ref':'runtime:'+name,'name':name,
                       'version':p['version'],'purl':'pkg:npm/'+name+'@'+p['version'],
                       'properties':[{'name':'inventory:scope','value':'SDK-runtime-build-tool'},
                                     {'name':'npm:integrity','value':p.get('integrity','unknown')}]})
sbom={'bomFormat':'CycloneDX','specVersion':'1.6','serialNumber':'urn:uuid:'+str(uuid.uuid4()),
      'version':1,'metadata':{'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'component':{'type':'framework','name':'Public Matrix native SDK '+platform,'version':'0.20.1'},
      'properties':[{'name':'inventory:limitation','value':'Declared SDK/generator workspace and build-tool inventory; not a claim every component is linked into each device binary.'}]},
      'components':components}
(root/'sbom.cdx.json').write_text(json.dumps(sbom,indent=2))
provenance={'kind':'unsigned-build-provenance-evidence','signedAttestation':False,
            'repository':os.environ['GITHUB_REPOSITORY'],'workflowCommit':os.environ['GITHUB_SHA'],
            'runID':os.environ['GITHUB_RUN_ID'],'runAttempt':os.environ['GITHUB_RUN_ATTEMPT'],
            'runURL':'https://github.com/'+os.environ['GITHUB_REPOSITORY']+'/actions/runs/'+os.environ['GITHUB_RUN_ID'],
            'platform':platform,'pins':pins,'applicationSourceIncluded':False,'applicationBuildPerformed':False,
            'physicalDeviceValidated':False}
(root/'provenance.json').write_text(json.dumps(provenance,indent=2))
files=sorted(p for p in root.rglob('*') if p.is_file())
assert files
manifest={'platform':platform,'files':[{'path':p.relative_to(root).as_posix(),'sha256':sha(p),'bytes':p.stat().st_size} for p in files]}
(root/'MANIFEST.json').write_text(json.dumps(manifest,indent=2))
(root/'SHA256SUMS').write_text(''.join(x['sha256']+'  '+x['path']+'\n' for x in manifest['files'])+sha(root/'MANIFEST.json')+'  MANIFEST.json\n')
archive=pathlib.Path('sdk-'+platform+'-'+os.environ['GITHUB_RUN_ID']+'.tar.gz')
with tarfile.open(archive,'x:gz') as out:
    for p in sorted(root.rglob('*')):
        assert not p.is_symlink(), 'No symlinks permitted in SDK evidence payload'
        if p.is_file():out.add(p,arcname=p.relative_to(root).as_posix(),recursive=False)
assert archive.stat().st_size < 2*1024**3, 'GitHub release asset size limit'
with tarfile.open(archive) as packed:
    for x in manifest['files']:
        data=packed.extractfile(x['path']).read()
        assert hashlib.sha256(data).hexdigest()==x['sha256']
pathlib.Path('SDK-ARCHIVE-SHA256.txt').write_text(sha(archive)+'  '+archive.name+'\n')
print('BEGIN SDK PAYLOAD FILE HASHES')
print((root/'SHA256SUMS').read_text(), end='')
print(sha(root/'SHA256SUMS')+'  SHA256SUMS')
print('END SDK PAYLOAD FILE HASHES')
print(pathlib.Path('SDK-ARCHIVE-SHA256.txt').read_text(), end='')
print('Verified public SDK payload:',archive.name,archive.stat().st_size,sha(archive))
