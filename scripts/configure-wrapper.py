"""Prepare the exact pinned public wrapper's SDK-only build configuration.

Never run npm scripts. This writes only a disposable wrapper checkout, supplied
explicitly as an argument. No application source is read or modified.
"""
import hashlib
import json
from pathlib import Path
import sys

ORIGINAL_CONFIG_SHA256='c6d4c9b355ab8695cffa56e05a51238090bdc4e9205108e96093e46747e8d61d'
OLD_SDK='1c44fb66214667c6d00acaf72ab592493653708b'
NEW_SDK='055c87000efdc164df188bed3395ac65df9819f9'


def corrected(data):
    if hashlib.sha256(data).hexdigest()!=ORIGINAL_CONFIG_SHA256:
        raise ValueError('Pinned wrapper config mismatch')
    text=data.decode()
    assert text.count(OLD_SDK)==1
    assert text.count('  cargoExtras: []')==2
    text=text.replace(OLD_SDK+' # matrix-sdk-0.18.0',NEW_SDK+' # reviewed matrix-sdk-0.20.1')
    # Explicit same SDK features for host and both mobile platforms.
    extras='  cargoExtras: ["--locked", "--features", "matrix-sdk-ffi/rustls-aws-lc-rs"]'
    text=text.replace('  cargoExtras: []',extras)
    text=text.replace('android:\n','android:\n  apiLevel: 24\n')
    return text


if __name__=='__main__':
    root=Path(sys.argv[1]).resolve()
    file=root/'ubrn.yaml'
    text=corrected(file.read_bytes())
    output=root/'ubrn-sdk-reviewed.yaml'
    with output.open('x',newline='\n') as stream:stream.write(text)
    package=json.loads((root/'package.json').read_text())
    # No upstream lifecycle, downloader, patch or release scripts may be inherited.
    package['scripts']={}
    with (root/'package.sdk-reviewed.json').open('x') as stream:json.dump(package,stream,indent=2)
    print(json.dumps({'config':output.name,'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),
                      'defaultFeatures':True,'features':['matrix-sdk-ffi/rustls-aws-lc-rs'],
                      'unsafeUpstreamScriptsExecuted':False}))
