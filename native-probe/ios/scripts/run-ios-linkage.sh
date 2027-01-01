#!/usr/bin/env bash
set -euo pipefail
# Prepared only. Owner file-inventory approval is required before publication.
test "$(uname -s)" = Darwin
test "$(uname -m)" = arm64
export DEVELOPER_DIR=/Applications/Xcode_26.2.app/Contents/Developer
test -d "$DEVELOPER_DIR"
xcodebuild -version | tee xcode-version.txt
grep -Fx 'Xcode 26.2' xcode-version.txt
xcrun simctl list devices available --json > simulator-devices.json
simulator_id=$(python3 - <<'PYCODE'
import json
x=json.load(open('simulator-devices.json'))
for runtime, devices in sorted(x['devices'].items()):
    if runtime.endswith('iOS-26-2'):
        for device in devices:
            if device.get('isAvailable'):
                print(device['udid'])
                raise SystemExit(0)
raise SystemExit('No available iOS 26.2 simulator; do not substitute another environment silently')
PYCODE
)
xcodebuild -list -json > xcode-schemes.json
xcodebuild -scheme MatrixSDKLinkProbe -destination "platform=iOS Simulator,id=$simulator_id" -derivedDataPath derived-data -resultBundlePath linkage-results.xcresult CODE_SIGNING_ALLOWED=NO test | tee linkage.log
