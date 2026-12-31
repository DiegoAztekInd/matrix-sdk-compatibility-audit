"""Fail closed on non-system ELF dependencies or symbols absent from API24 stubs.

Use the exact selected NDK llvm-readelf and its target-specific API24 sysroot
libraries. Versioned dynamic symbols retain their version suffixes. Does not
execute the library or claim physical Android acceptance.
"""
from pathlib import Path
import json
import re
import subprocess
import sys

ALLOWED = {'libc.so', 'libm.so', 'libdl.so', 'liblog.so'}


def dynamic_symbols(text, undefined):
    found = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 8 or not fields[0].endswith(':'):
            continue
        _, _, _, _, binding, visibility, section, name, *rest = fields
        if binding not in {'GLOBAL', 'WEAK'} or visibility not in {'DEFAULT', 'PROTECTED'}:
            continue
        if (section == 'UND') != undefined:
            continue
        # Weak undefined functions may legally remain unresolved at runtime;
        # nevertheless require them in API24 here: conservative fail closed.
        found.add(name.replace('@@', '@'))
    return found


def validate(needed, required, available):
    if not needed or not needed <= ALLOWED:
        raise ValueError('Unapproved dynamic dependencies: '+str(sorted(needed-ALLOWED)))
    missing = required - available
    if missing:
        raise ValueError('Symbols unavailable in selected API24 system stubs: '+str(sorted(missing)))
    return {'passed':True,'needed':sorted(needed),'undefinedSymbolsChecked':len(required),
            'apiLevel':24,'physicalDeviceValidated':False}


if __name__ == '__main__':
    readelf, library, stubdir = sys.argv[1:]
    def run(*args):
        return subprocess.check_output([readelf,*args],text=True)
    needed=set(re.findall(r'\(NEEDED\).*\[([^\]]+)\]',run('--dynamic',library)))
    required=dynamic_symbols(run('--dyn-syms','--wide',library),True)
    assert required, 'No imports found; cannot establish API24 compatibility'
    available=set()
    for name in sorted(needed):
        assert name in ALLOWED, 'Non-system library: '+name
        file=Path(stubdir)/name
        assert file.is_file(), 'Exact target API24 stub missing: '+str(file)
        available |= dynamic_symbols(run('--dyn-syms','--wide',str(file)),False)
    print(json.dumps(validate(needed,required,available),indent=2))
