#!/usr/bin/env bash
set -euo pipefail
export GIT_TERMINAL_PROMPT=0 CARGO_TERM_COLOR=never npm_config_ignore_scripts=true RUSTUP_TOOLCHAIN=1.96.0
if [ "$PLATFORM" = ios ]; then
  export DEVELOPER_DIR=/Applications/Xcode_26.2.app/Contents/Developer
  test -d "$DEVELOPER_DIR"
  xcodebuild -version
  export IPHONEOS_DEPLOYMENT_TARGET=15.1
  rustup target add --toolchain 1.96.0 aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
  bash review/scripts/build-wrapper-sdk.sh
  for target in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do
    test -s "sdk/target/$target/release/libmatrix_sdk_ffi.a"
    mkdir -p "out/libs/$target"
    cp "sdk/target/$target/release/libmatrix_sdk_ffi.a" "out/libs/$target/"
  done
  cp -R wrapper/ios/swift out/swift
  # Canonical wrapper build already created the sole XCFramework.
  test -d out/wrapper/build/RnMatrixRustSdk.xcframework
  python3 - <<'PY'
import plistlib
p=plistlib.load(open('out/wrapper/build/RnMatrixRustSdk.xcframework/Info.plist','rb'))
libs=p['AvailableLibraries'];assert len(libs)==2
assert any(x['SupportedArchitectures']==['arm64'] and x.get('SupportedPlatformVariant') is None for x in libs)
assert any(set(x['SupportedArchitectures'])=={'arm64','x86_64'} and x.get('SupportedPlatformVariant')=='simulator' for x in libs)
assert all(x['SupportedPlatform']=='ios' for x in libs)
PY
elif [ "$PLATFORM" = android ]; then
  # Proposed preinstalled NDK patch version requires independent compatibility review.
  export ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/27.3.13750724"
  test -f "$ANDROID_NDK_HOME/source.properties"
  grep -q '27.3.13750724' "$ANDROID_NDK_HOME/source.properties"
  toolchain="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
  rustup target add --toolchain 1.96.0 aarch64-linux-android armv7-linux-androideabi
  for pair in 'aarch64-linux-android:aarch64-linux-android:arm64-v8a' 'armv7-linux-androideabi:armv7a-linux-androideabi:armeabi-v7a'; do
    target=${pair%%:*}; tail=${pair#*:}; clang_target=${tail%%:*}; abi=${tail##*:}
    key=$(printf '%s' "$target" | tr '[:lower:]-' '[:upper:]_')
    cc_key=$(printf '%s' "$target" | tr '-' '_')
    export "CARGO_TARGET_${key}_LINKER=$toolchain/${clang_target}24-clang"
    export "CARGO_TARGET_${key}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
    export "CC_${cc_key}=$toolchain/${clang_target}24-clang"
    export "AR_${cc_key}=$toolchain/llvm-ar"
  done
  bash review/scripts/build-wrapper-sdk.sh
  for pair in 'aarch64-linux-android:aarch64-linux-android:arm64-v8a' 'armv7-linux-androideabi:armv7a-linux-androideabi:armeabi-v7a'; do
    target=${pair%%:*}; tail=${pair#*:}; clang_target=${tail%%:*}; abi=${tail##*:}
    test -s "sdk/target/$target/release/libmatrix_sdk_ffi.so"
    mkdir -p "out/jniLibs/$abi"
    cp "sdk/target/$target/release/libmatrix_sdk_ffi.so" "out/jniLibs/$abi/"
    "$toolchain/llvm-readelf" --file-header --program-headers "out/jniLibs/$abi/libmatrix_sdk_ffi.so" > "out/metadata/$abi-elf.txt"
    "$toolchain/llvm-nm" -D --defined-only "out/jniLibs/$abi/libmatrix_sdk_ffi.so" > "out/metadata/$abi-symbols.txt"
    python3 review/scripts/verify-elf.py "out/jniLibs/$abi/libmatrix_sdk_ffi.so" "$abi"
    sysroot_triple=${target}; if [ "$abi" = armeabi-v7a ]; then sysroot_triple=arm-linux-androideabi; fi
    python3 review/scripts/verify-android-system-api.py "$toolchain/llvm-readelf" "out/jniLibs/$abi/libmatrix_sdk_ffi.so" "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/$sysroot_triple/24" > "out/metadata/$abi-api24.json"
  done
  cp -R wrapper/android/src/main/java out/kotlin
else
  echo 'Unapproved SDK platform' >&2; exit 1
fi
# Compare metadata and all defined UniFFI exports for every original mobile slice.
for library in out/libs/*/libmatrix_sdk_ffi.a out/jniLibs/*/libmatrix_sdk_ffi.so; do
  [ -f "$library" ] || continue
  target=$(basename "$(dirname "$library")")
  mkdir -p "out/abi-evidence/$target/ts" "out/abi-evidence/$target/cpp"
  generator/target/release/uniffi-bindgen-react-native generate jsi bindings --library "$library" --ts-dir "out/abi-evidence/$target/ts" --cpp-dir "out/abi-evidence/$target/cpp" --no-format
  if [ "$PLATFORM" = ios ]; then
    nm -gU "$library" > "out/abi-evidence/$target/symbols.txt"
    xcrun otool -l "$library" > "out/abi-evidence/$target/load-commands.txt"
    python3 review/scripts/verify-ios-minimum.py "out/abi-evidence/$target/load-commands.txt" "$target" > "out/abi-evidence/$target/minimum-os.json"
  else
    "$toolchain/llvm-nm" -D --defined-only "$library" > "out/abi-evidence/$target/symbols.txt"
  fi
  python3 review/scripts/verify-target-api.py out/bindings/ts "out/abi-evidence/$target/ts" out/metadata/host-symbols.txt "out/abi-evidence/$target/symbols.txt" > "out/abi-evidence/$target/comparison.json"
done
python3 - <<'PY'
import json,hashlib,pathlib
p=json.load(open('review/sdk-compile-pins.json'))
for file,key in [('sdk/Cargo.lock','matrixSDKResolvedCargoLockSHA256'),('generator/Cargo.lock','generatorCargoLockSHA256')]:
    assert hashlib.sha256(pathlib.Path(file).read_bytes()).hexdigest()==p[key], 'Build mutated reviewed lock: '+file
PY
python3 review/scripts/package-evidence.py "$PLATFORM"
