"""Compare generated API checksums to the newly built host SDK, not a phone."""
import ctypes
import json
import pathlib
import re
import sys

library=ctypes.CDLL(str(pathlib.Path(sys.argv[1]).resolve()))
texts=[p.read_text() for p in pathlib.Path(sys.argv[2]).glob('*.ts')]
joined='\n'.join(texts)
assert 'loadUserReceipt' in joined, 'Explicit receipt getter missing'
pairs=re.findall(r'nativeModule\(\)\.([A-Za-z_][A-Za-z_0-9]*checksum[A-Za-z_0-9]*)\(\)\s*!==\s*(\d+)',joined)
assert pairs, 'No generated synchronous checksum checks found'
checks=[]
for symbol,expected in sorted(set(pairs)):
    function=getattr(library,symbol)
    function.argtypes=[]
    function.restype=ctypes.c_uint16
    actual=function()
    assert actual==int(expected), (symbol,actual,expected)
    checks.append({'symbol':symbol,'expected':int(expected),'actual':actual})
print(json.dumps({'hostOnly':True,'physicalDeviceValidation':False,
                  'explicitReceiptGetterPresent':True,'checksums':checks},indent=2))
