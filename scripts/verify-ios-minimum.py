"""Validate every archived Mach-O member's platform and minimum OS metadata."""
import json
from pathlib import Path
import re
import sys


def version(value):
    parts=tuple(int(x) for x in value.split('.'))
    return parts+(0,)*(3-len(parts))


def verify(text,target,maximum='15.1'):
    if target not in {'aarch64-apple-ios','aarch64-apple-ios-sim','x86_64-apple-ios'}:
        raise ValueError('Unapproved iOS target')
    expected='2' if target=='aarch64-apple-ios' else '7'
    blocks=re.split(r'^([^\n]+\([^\n]+\)):\s*$',text,flags=re.M)
    if len(blocks)<3:raise ValueError('No archive member metadata')
    records=[]
    for i in range(1,len(blocks),2):
        name,commands=blocks[i],blocks[i+1]
        if 'LC_BUILD_VERSION' in commands:
            matches=re.findall(r'cmd LC_BUILD_VERSION\s+cmdsize \d+\s+platform (\S+)\s+minos ([0-9.]+)',commands)
            if len(matches)!=1:raise ValueError('Missing/ambiguous build version: '+name)
            platform,minimum=matches[0]
            allowed={expected, 'IOS' if expected=='2' else 'IOSSIMULATOR'}
            if platform not in allowed:raise ValueError('Wrong Apple platform: '+name)
        elif 'LC_VERSION_MIN_IPHONEOS' in commands:
            matches=re.findall(r'cmd LC_VERSION_MIN_IPHONEOS\s+cmdsize \d+\s+version ([0-9.]+)',commands)
            if len(matches)!=1:raise ValueError('Ambiguous legacy iOS version: '+name)
            minimum=matches[0];platform='legacy-iphoneos-target-architecture-checked-separately'
        else:raise ValueError('No minimum iOS metadata: '+name)
        if version(minimum)>version(maximum):raise ValueError('Minimum iOS exceeds application baseline: '+name)
        records.append({'member':name,'minimumOS':minimum,'platform':platform})
    if not records:raise ValueError('Empty archive')
    return {'passed':True,'target':target,'maximumMinimumOS':maximum,'members':records,'physicalDeviceValidated':False}


if __name__=='__main__':
    print(json.dumps(verify(Path(sys.argv[1]).read_text(),sys.argv[2]),indent=2))
