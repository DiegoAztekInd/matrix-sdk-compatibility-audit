"""Compare cross-target metadata/exports without executing a mobile binary.

Inputs are generated TS plus nm defined-symbol listings from the exact host and
target SDK libraries. Symbol equality alone is insufficient: checksum constants
must also match. Physical device execution remains a separate requirement.
"""
import json
import pathlib
import re
import sys


def checksums(folder):
    text = '\n'.join(p.read_text() for p in sorted(pathlib.Path(folder).rglob('*.ts')))
    if 'loadUserReceipt' not in text:
        raise ValueError('Explicit receipt getter missing')
    pairs = re.findall(r'nativeModule\(\)\.([A-Za-z_][A-Za-z_0-9]*checksum[A-Za-z_0-9]*)\(\)\s*!==\s*(\d+)', text)
    if not pairs:
        raise ValueError('No generated checksum comparisons')
    result = {}
    for name, value in pairs:
        value = int(value)
        if name in result and result[name] != value:
            raise ValueError('Conflicting checksum constant: ' + name)
        result[name] = value
    return result


def exports(file):
    result = set()
    for line in pathlib.Path(file).read_text().splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[-2].upper() == 'U':
            continue
        symbol = parts[-1]
        # Mach-O C symbols carry one leading underscore; ELF symbols do not.
        if symbol.startswith(('_uniffi_', '_ffi_')):
            symbol = symbol[1:]
        if symbol.startswith(('uniffi_', 'ffi_')):
            result.add(symbol)
    if not result:
        raise ValueError('No defined UniFFI exports')
    return result


def verify(host_ts, target_ts, host_symbols, target_symbols):
    expected, actual = checksums(host_ts), checksums(target_ts)
    if actual != expected:
        raise ValueError('Host/target metadata checksum map differs')
    host, target = exports(host_symbols), exports(target_symbols)
    if host != target:
        raise ValueError('Host/target exported UniFFI API differs: ' + json.dumps({
            'missing': sorted(host-target), 'unexpected': sorted(target-host)}))
    if not set(expected).issubset(host):
        raise ValueError('Generated checksum function absent from native exports')
    return {'passed': True, 'checksumCount': len(expected), 'exportCount': len(host),
            'mobileBinaryExecuted': False, 'physicalDeviceValidated': False}


if __name__ == '__main__':
    print(json.dumps(verify(*sys.argv[1:]), indent=2))
