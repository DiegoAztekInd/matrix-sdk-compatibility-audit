"""Fail closed on dependency drift outside the reviewed UniFFI version change."""
import collections
import json
import pathlib
import sys
import tomllib

FAMILY = {'uniffi', 'uniffi_bindgen', 'uniffi_build', 'uniffi_core',
          'uniffi_internal_macros', 'uniffi_macros', 'uniffi_meta',
          'uniffi_pipeline', 'uniffi_testing', 'uniffi_udl'}


def validate(before, after):
    errors = []
    def unrelated(packages):
        return collections.Counter((p['name'], p['version'], p.get('source', ''),
                                    p.get('checksum', ''))
                                   for p in packages if p['name'] not in FAMILY)
    if unrelated(before) != unrelated(after):
        errors.append('Unrelated package identity/version/source/checksum changed or added/removed')
    if collections.Counter(p['name'] for p in before if p['name'] in FAMILY) != collections.Counter(p['name'] for p in after if p['name'] in FAMILY):
        errors.append('UniFFI family package additions/removals require review')
    for p in after:
        if p['name'] in FAMILY and (p['version'] != '0.32.2' or p.get('source') != 'registry+https://github.com/rust-lang/crates.io-index' or not p.get('checksum')):
            errors.append('Unexpected UniFFI version/source/checksum: ' + p['name'])
    # Do not permit unrelated dependency-edge drift either. Only references to
    # the exact upgraded UniFFI packages may change in other package records.
    def normalize(deps):
        result = []
        for dep in deps:
            words = dep.split()
            if words[0] in FAMILY and len(words) > 1 and words[1] in {'0.31.2', '0.32.2'}:
                words[1] = '<reviewed-uniffi-version>'
            result.append(' '.join(words))
        return sorted(result)
    old = {(p['name'], p['version'], p.get('source', '')): p for p in before if p['name'] not in FAMILY}
    for p in after:
        key = p['name'], p['version'], p.get('source', '')
        if key in old and normalize(old[key].get('dependencies', [])) != normalize(p.get('dependencies', [])):
            errors.append('Unrelated dependency edges changed: ' + p['name'])
    return errors


if __name__ == '__main__':
    before = tomllib.loads(pathlib.Path(sys.argv[1]).read_text())['package']
    after = tomllib.loads(pathlib.Path(sys.argv[2]).read_text())['package']
    errors = validate(before, after)
    print(json.dumps({'lockScopePassed': not errors, 'errors': errors,
                      'beforePackages': len(before), 'afterPackages': len(after)}, indent=2))
    sys.exit(bool(errors))
