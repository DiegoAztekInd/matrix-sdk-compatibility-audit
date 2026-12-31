"""Non-executing architecture and load-segment alignment verification."""
import pathlib
import struct
import sys

b=pathlib.Path(sys.argv[1]).read_bytes()
assert b[:4]==b'\x7fELF' and b[5]==1
abi=sys.argv[2]
machine=struct.unpack_from('<H',b,18)[0]
if abi=='arm64-v8a':
    assert b[4]==2 and machine==183
    offset=struct.unpack_from('<Q',b,32)[0]
    size,count=struct.unpack_from('<HH',b,54)
    alignment=lambda o:struct.unpack_from('<Q',b,o+48)[0]
    positions=lambda o:struct.unpack_from('<QQ',b,o+8)
    assert size>=56
else:
    assert abi=='armeabi-v7a' and b[4]==1 and machine==40
    offset=struct.unpack_from('<I',b,28)[0]
    size,count=struct.unpack_from('<HH',b,42)
    alignment=lambda o:struct.unpack_from('<I',b,o+28)[0]
    positions=lambda o:struct.unpack_from('<II',b,o+4)
    assert size>=32
assert offset+size*count<=len(b), 'Program header table exceeds file'
headers=[offset+i*size for i in range(count)
         if struct.unpack_from('<I',b,offset+i*size)[0]==1]
loads=[alignment(o) for o in headers]
assert loads and all(x>=16384 and x&(x-1)==0 for x in loads),loads
for header in headers:
    file_offset,virtual_address=positions(header)
    assert file_offset%alignment(header)==virtual_address%alignment(header), 'Load offset/address alignment mismatch'
print(abi,'ELF architecture and 16 KiB load-segment alignment verified',loads)
