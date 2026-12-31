#!/usr/bin/env bash
set -euo pipefail
# SDK-only canonical build. No npm hooks, application checkout or application build.
export RUSTUP_TOOLCHAIN=1.96.0 npm_config_ignore_scripts=true
generator="$PWD/generator/target/release/uniffi-bindgen-react-native"
test -x "$generator"
test -s wrapper/ubrn-sdk-reviewed.yaml
# Remove only generated output in the disposable pinned wrapper checkout.
python3 - <<'PY'
import pathlib,shutil
root=pathlib.Path('wrapper').resolve()
assert root.parent==pathlib.Path.cwd().resolve() and (root/'.git').is_dir()
for name in ['android/src/main/java/uniffi','src/generated','cpp/generated','ios/swift','build']:
    path=root/name
    assert path.resolve().is_relative_to(root)
    if path.exists():shutil.rmtree(path)
PY
if [ "$PLATFORM" = android ]; then
  # New prerequisite remains independently gated; do not silently download a tool.
  python3 - <<'PY'
import json
p=json.load(open('review/sdk-compile-pins.json'))
assert p['cargoNDKSourceAndLockAuditApproved'] is True, 'cargo-ndk source/lock audit review required'
assert p['cargoNDKVersion']=='4.1.2'
assert p['cargoNDKSourceSHA256']=='903cc87cda6ab7a2ff82a74065e1c2ae5baa869546b32eb4aacabcc6ed5a670f'
PY
  curl --fail --location --proto '=https' --tlsv1.2 https://static.crates.io/crates/cargo-ndk/cargo-ndk-4.1.2.crate -o cargo-ndk.crate
  python3 - <<'PY'
import hashlib,tarfile,os,json
p=json.load(open('review/sdk-compile-pins.json'))
assert hashlib.sha256(open('cargo-ndk.crate','rb').read()).hexdigest()==p['cargoNDKSourceSHA256']
with tarfile.open('cargo-ndk.crate') as t:t.extractall(os.path.join(os.environ['RUNNER_TEMP'],'ndk-source'),filter='data')
lock=os.path.join(os.environ['RUNNER_TEMP'],'ndk-source/cargo-ndk-4.1.2/Cargo.lock')
assert hashlib.sha256(open(lock,'rb').read()).hexdigest()==p['cargoNDKCargoLockSHA256']
reviewed='review/locks/cargo-ndk.Cargo.lock'
assert hashlib.sha256(open(reviewed,'rb').read()).hexdigest()==p['cargoNDKResolvedCargoLockSHA256']
import shutil
shutil.copyfile(reviewed,lock)
PY
  cargo +1.96.0 metadata --locked --format-version 1 --manifest-path "$RUNNER_TEMP/ndk-source/cargo-ndk-4.1.2/Cargo.toml" > out/metadata/cargo-ndk-tool-cargo-metadata.json
  cp "$RUNNER_TEMP/ndk-source/cargo-ndk-4.1.2/Cargo.lock" out/metadata/cargo-ndk-tool.Cargo.lock
  cargo +1.96.0 install --path "$RUNNER_TEMP/ndk-source/cargo-ndk-4.1.2" --locked --root "$RUNNER_TEMP/ndk-tool"
  export PATH="$RUNNER_TEMP/ndk-tool/bin:$PATH"
  cargo ndk --version
  # Set before canonical Cargo execution; global RUSTFLAGS take precedence over
  # the generator's target-config fallback flag assignment.
  unset CARGO_ENCODED_RUSTFLAGS
  export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"

  "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" --version
elif [ "$PLATFORM" = ios ]; then
  xcrun clang --version
else
  echo 'Unapproved SDK platform' >&2; exit 1
fi
cmake --version
( cd wrapper; "$generator" build "$PLATFORM" --config ubrn-sdk-reviewed.yaml --release --native-bindings --and-generate )
mkdir -p out/wrapper
cp -R wrapper/cpp wrapper/src wrapper/android wrapper/ios out/wrapper/
cp wrapper/ReactNativeMatrixSdk.podspec wrapper/react-native.config.js wrapper/LICENSE out/wrapper/
if [ "$PLATFORM" = ios ]; then
  mkdir -p out/wrapper/build
  cp -R wrapper/build/RnMatrixRustSdk.xcframework out/wrapper/build/
fi
cp wrapper/ubrn-sdk-reviewed.yaml out/wrapper/ubrn.yaml
cp wrapper/package.sdk-reviewed.json out/wrapper/package.json
node review/scripts/package-wrapper-js.cjs
test -n "$(find out/wrapper/src/generated -name '*.ts' -type f -print -quit)"
