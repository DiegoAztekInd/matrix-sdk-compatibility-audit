#!/usr/bin/env bash
set -euo pipefail
export GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 CARGO_TERM_COLOR=never
export npm_config_ignore_scripts=true RUSTUP_TOOLCHAIN=1.96.0
python3 - <<'PY'
import json,re,hashlib,pathlib,os
p=json.load(open('review/sdk-compile-pins.json'))
assert os.environ['GITHUB_REPOSITORY']==p['repository'], 'Unapproved SDK repository'
for key in ['independentCompilationWorkflowReviewApproved','auditResultsIndependentlyApproved',
            'nativeSDKCompilationEnabled','releasePublicationIndependentlyApproved']:
    assert p[key] is True, 'Uncleared gate: '+key
assert p['independentlyClearedPlatforms'][os.environ['PLATFORM']] is True, 'Platform-specific independent compilation clearance required'
assert p['repositoryReleaseSafeguardsIndependentlyVerified'] is True, 'Immutable release/tag protection verification required'
if os.environ['PLATFORM']=='android':
    assert p['cargoNDKSourceAndLockAuditApproved'] is True, 'Reviewed cargo-ndk tool required before compilation'
    assert re.fullmatch('[a-f0-9]{64}',p['cargoNDKResolvedCargoLockSHA256'] or ''), 'Reviewed cargo-ndk security lock required'
    assert hashlib.sha256(pathlib.Path('review/locks/cargo-ndk.Cargo.lock').read_bytes()).hexdigest()==p['cargoNDKResolvedCargoLockSHA256']
assert re.fullmatch('[a-f0-9]{64}',p['generatorCargoLockSHA256'] or ''), 'Reviewed resolved generator lock required'
assert re.fullmatch('[a-f0-9]{64}',p['matrixSDKResolvedCargoLockSHA256'] or ''), 'Reviewed security-remediated SDK lock required'
assert re.fullmatch('[a-f0-9]{40}',p['independentlyClearedAuditCommit'] or ''), 'Exact independently cleared audit commit required'
assert hashlib.sha256(pathlib.Path('review/patches/generator-compatibility-r02.patch').read_bytes()).hexdigest()==p['generatorPortPatchSHA256']
assert hashlib.sha256(pathlib.Path('review/locks/generator.Cargo.lock').read_bytes()).hexdigest()==p['generatorCargoLockSHA256']
assert hashlib.sha256(pathlib.Path('review/locks/sdk.Cargo.lock').read_bytes()).hexdigest()==p['matrixSDKResolvedCargoLockSHA256']
PY
curl --fail --location --proto '=https' --tlsv1.2 https://static.rust-lang.org/dist/channel-rust-1.96.0.toml -o rust-manifest.toml
python3 - <<'PY'
import hashlib,json
p=json.load(open('review/sdk-compile-pins.json'))
assert hashlib.sha256(open('rust-manifest.toml','rb').read()).hexdigest()==p['rustManifestSHA256']
PY
rustup toolchain install 1.96.0 --profile minimal --no-self-update
rustc +1.96.0 --version --verbose
cargo +1.96.0 --version
node --version
npm --version
gh --version
cmake --version
fetch_source() {
  git -c credential.helper= -c core.hooksPath=/dev/null init "$1"
  git -C "$1" -c credential.helper= fetch --depth 1 "$2" "$3"
  git -C "$1" -c core.hooksPath=/dev/null -c core.autocrlf=false checkout --detach FETCH_HEAD
  test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
fetch_source wrapper https://github.com/unomed-dev/react-native-matrix-sdk.git fb1204910ac43de120955ea56a84a170db5d0ba1
mkdir -p wrapper/rust_modules
fetch_source wrapper/rust_modules/matrix-rust-sdk https://github.com/matrix-org/matrix-rust-sdk.git 055c87000efdc164df188bed3395ac65df9819f9
ln -s wrapper/rust_modules/matrix-rust-sdk sdk
python3 review/scripts/configure-wrapper.py wrapper
fetch_source generator https://github.com/jhugman/uniffi-bindgen-react-native.git f67d13e741141c5ddfd7ffb6176311fde8da3259
python3 - <<'PY'
import hashlib,json,pathlib
p=json.load(open('review/sdk-compile-pins.json'))
for file,key in [('sdk/Cargo.lock','matrixSDKCargoLockSHA256'),('generator/Cargo.lock','generatorOriginalCargoLockSHA256'),('generator/typescript/package-lock.json','generatorRuntimeNPMLockSHA256')]:
    assert hashlib.sha256(pathlib.Path(file).read_bytes()).hexdigest()==p[key],file
PY
git -C generator apply --check ../review/patches/generator-compatibility-r02.patch
git -C generator apply ../review/patches/generator-compatibility-r02.patch
cp review/locks/generator.Cargo.lock generator/Cargo.lock
cp review/locks/sdk.Cargo.lock sdk/Cargo.lock
mkdir -p out/bindings/ts out/bindings/cpp out/metadata out/licenses
cp review/licenses/* out/licenses/
cargo +1.96.0 metadata --locked --format-version 1 --manifest-path sdk/Cargo.toml > out/metadata/sdk-cargo-metadata.json
cargo +1.96.0 metadata --locked --format-version 1 --manifest-path generator/Cargo.toml > out/metadata/generator-cargo-metadata.json
cp sdk/Cargo.lock out/metadata/sdk.Cargo.lock
cp generator/Cargo.lock out/metadata/generator.Cargo.lock
cargo +1.96.0 build --locked --release --manifest-path generator/Cargo.toml -p uniffi-bindgen-react-native --no-default-features
cargo +1.96.0 test --locked --manifest-path generator/Cargo.toml -p ubrn_bindgen --lib --no-default-features
npm --prefix generator/typescript ci --ignore-scripts --no-audit --no-fund
set +e
npm --prefix generator/typescript audit --json > out/metadata/runtime-npm-audit.json
npm_status=$?
set -e
test "$npm_status" -eq 0
node generator/typescript/node_modules/typescript/bin/tsc -p generator/typescript/tsconfig.esm.json
node generator/typescript/node_modules/typescript/bin/tsc -p generator/typescript/tsconfig.cjs.json
python3 - <<'PY'
import pathlib,json
pathlib.Path('generator/typescript/dist/cjs/package.json').write_text(json.dumps({'type':'commonjs'}))
PY
# Build only public SDK packages. No application checkout, EAS or signing.
cargo +1.96.0 build --locked --release --manifest-path sdk/Cargo.toml -p matrix-sdk-ffi -p uniffi-bindgen --features matrix-sdk-ffi/rustls-aws-lc-rs
if [ "$PLATFORM" = ios ]; then hostlib=sdk/target/release/libmatrix_sdk_ffi.dylib; else hostlib=sdk/target/release/libmatrix_sdk_ffi.so; fi
generator/target/release/uniffi-bindgen-react-native generate jsi bindings --library "$hostlib" --ts-dir out/bindings/ts --cpp-dir out/bindings/cpp --no-format
if [ "$PLATFORM" = ios ]; then nm -gU "$hostlib" > out/metadata/host-symbols.txt; else nm -D --defined-only "$hostlib" > out/metadata/host-symbols.txt; fi
python3 review/scripts/verify-bindings.py "$hostlib" out/bindings/ts > out/metadata/host-binding-checksums.json
mkdir -p out/runtime-core out/runtime-legacy/typescript/dist/esm out/runtime-legacy/typescript/dist/cjs
cp -R generator/typescript/dist generator/typescript/src out/runtime-core/
cp generator/typescript/README.md generator/LICENSE out/runtime-core/
cp -R generator/cpp out/runtime-legacy/
cp generator/LICENSE generator/uniffi-bindgen-react-native.podspec out/runtime-legacy/
python3 - <<'PY'
import json,pathlib
core=json.load(open('generator/typescript/package.json'))
core['scripts']={}
core.pop('devDependencies',None)
core['version']='0.31.0-8.sdk0322r02'
pathlib.Path('out/runtime-core/package.json').write_text(json.dumps(core,indent=2))
p=json.load(open('generator/package.json'))
p['scripts']={}
p.pop('bin',None)
p.pop('devDependencies',None)
p['version']='0.31.0-8.sdk0322r02'
p['dependencies']={'@ubjs/core':'0.31.0-8.sdk0322r02'}
pathlib.Path('out/runtime-legacy/package.json').write_text(json.dumps(p,indent=2))
pathlib.Path('out/runtime-legacy/typescript/dist/esm/package.json').write_text('{"type":"module"}')
pathlib.Path('out/runtime-legacy/typescript/dist/esm/index.js').write_text('export * from "@ubjs/core";\n')
pathlib.Path('out/runtime-legacy/typescript/dist/esm/index.d.ts').write_text('export * from "@ubjs/core";\n')
pathlib.Path('out/runtime-legacy/typescript/dist/cjs/package.json').write_text('{"type":"commonjs"}')
pathlib.Path('out/runtime-legacy/typescript/dist/cjs/index.js').write_text('module.exports = require("@ubjs/core");\n')
PY
