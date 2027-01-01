# Official SDK-only Android16KiB runtime probe — proposal

Manual standard public GitHub Ubuntu24.04 runner only, repository ID1519844091/main. All clearance flags are false. No publication or execution is authorized by this file.

Uses exact generic Java ClientBuilder constructor/release instrumentation and a manifest with no permissions, account or network access. Original reviewed SDK26.12.17/JNA5.18.1 and21 dependency metadata inputs are hash-pinned. No private application/Expo bridge, Matrix server, credentials, app build number or application build credit is involved.

Pipeline: verified Microsoft Java17 signature and SHA256; fixed Google CLI19/build-tools35/adb37.0.3/emulator37.3.10/API35/16KiBimage archives using official HTTPS+publishedSHA1+locally verifiedSHA256; javac with annotation processing disabled; D8/aapt2;16KiB zip alignment; fresh ephemeral test signing key; signature/permission checks; actual KVM guest page-size and JNI/JNA/UniFFI constructor/release instrumentation. No Gradle/AGP/plugin bootstrap, install hooks, sdkmanager installation or TCG fallback. No Actions dependencies or artifact publication. Notices retained in temporary APK; test key never exported.

Explicit privileged ephemeral-runner requirements: temporarily grant only the runner user access to existing /dev/kvm (backup/restore ACL); create a separate Linux network namespace with only loopback; drop back to the runner UID/GID before emulator/adb run. No host drivers, firewall changes, reboot, live services or physical G16 lifecycle changes. No outbound route in runtime namespace. Existing runner tools must be available; no apt installs. At least20GiB free disk before preparation,6GiB remaining before runtime and4GiB available RAM are required. If unavailable, stop; do not weaken checks or delete unrelated files.

Shared-Java fixture verified on the isolated existing SDK: all six exact installed IDs, no warnings, and successful AVD configuration with the correct16KiB image/tag/ABI after the three pinned official metadata files are materialized. Original SDK/image payload bytes were unchanged; no emulator was launched. Unverified prerequisites: actual hosted nested KVM availability and Linux runtime execution. The proposal has not run on Ubuntu. It must fail closed if the runner lacks these capabilities. A PASS proves only generic SDK load/release on an actual16KiB x86_64 guest, not private Expo bridge linkage, complete messaging, physical devices or beta readiness.

Before publication/execution: independent workflow clearance, exact Owner public-inventory approval, execution approval, Google checksum-policy approval, license acceptance and explicit ephemeral KVM/network-namespace approval must all be true in a separately reviewed change. Existing iOS probe files are untouched; all new sources are namespaced android16k-probe/ except this uniquely named workflow.

## Sources and licenses

- Official SDK: https://github.com/matrix-org/matrix-rust-components-kotlin/releases/tag/sdk-v26.12.17
- SDK underlying revision997dd25af8db25ae7464a55f9bef20052bfb8185.
- Google metadata: https://dl.google.com/android/repository/repository2-3.xml
- Microsoft signed JDK17.0.21.1, fingerprintB602433384B8991302924D8235531D315B21C189.
- Dependency coordinates, exact URLs, byte sizes, hashes and closure are in pins.json.

Generic proposed harness files require Owner approval before public publication. Dependency licenses remain applicable. This proposal does not authorize distributing SDK APKs or binaries.

## R05 diagnostics-only proposal

The preceding R04 attempt compiled its generic APK but reached the existing emulator boot timeout. It did not reach native SDK constructor or guest page-size acceptance. This is not evidence of an SDK defect. R05 adds evidence collection only; it does not fix or retry boot, change the emulator arguments, extend the 240-second boot deadline, alter package pins, remove a gate or introduce software emulation.

After success or failure, one `SDK_PROBE_DIAGNOSTICS` JSON line is emitted to the normal job log. It is always labeled `diagnosticOnly: true` and cannot create an SDK acceptance result. The strict export schema contains only closed-vocabulary states and bounded numeric facts:

- Seven fixed read-only ADB queries: device state/counts, boot completion, boot animation, ABI, SDK level and page size. No arbitrary shell commands, all-properties dump, logcat, account data or environment dump.
- Each diagnostic client has at most two seconds of capture and a 4 KiB output buffer. Collection has a shared 15-second budget, plus at most one second for final diagnostic-client cleanup. The original emulator teardown timeouts remain 15 and 10 seconds.
- Only `emulator.log` and `instrumentation.log` inside the new work directory are eligible for reading. Readers reject links, multiple-link files and changed file identities, and read at most the last 64 KiB. Emulator analysis examines at most 256 lines.
- No raw log line, serial, path, token or exception message is exported. Known graphics, memory, KVM, Qt, ADB and crash patterns produce fixed diagnostic codes; unknown error lines are counted rather than guessed or quoted. Unrecognized causes can therefore remain unresolved.
- Emulator version/backend and existing instrumentation assertion values are extracted only through bounded formats. A page size reported by diagnostics is not a passing runtime assertion.
- Before/after process state, the original terminate/wait/kill outcome, return code and log closure are recorded. An exception during teardown still fails the job. The unchanged original harness does not prove ADB-server cleanup; this limitation is explicitly reported as unverified rather than claiming a clean namespace lifecycle.

Diagnostics failures cannot suppress the original runtime error, and diagnostics do not invoke installation or instrumentation. All six approval flags remain false in this local proposal. Publication of the revised exact inventory, flags changes, execution and any further runtime correction require their applicable approval and independent review.

## R06 isolated ADB startup proposal — unproven hypothesis

R06 adds one bounded `adb start-server` call before emulator launch. A missing ADB key at first launch is a plausible initialization race, not a confirmed explanation for the preceding timeout. This proposal has not executed an emulator or native SDK.

The runtime subprocess environment binds Linux `HOME` and the legacy SDK fallback to the disposable work directory, with both SDK user preferences and emulator preferences at its fresh `.android` subdirectory. Inherited ADB server/socket/port, vendor-key, serial and log/trace overrides are rejected before startup. No host environment or settings change. The server receives a 15-second timeout; a failure stops before emulator launch. Regular single-link key files must exist with bounded sizes and private-key permissions before launch. Key contents are never read, hashed, printed or uploaded.

This alignment is conservative across supported preference mechanisms: current official AOSP source resolves Linux ADB's home from `HOME`, and Android's documented SDK/emulator defaults use `.android`. These sources explain why setting only SDK preference variables is not sufficient evidence of a shared ADB key home; they are not a claim that the exact platform-tools binary's complete source provenance has been reconstructed.

- https://android.googlesource.com/platform/packages/modules/adb/+/refs/heads/main/adb_utils.cpp (observed blob `7f65ed88799b61ce2186022d76da947f8c3e3e7a`)
- https://developer.android.com/tools/variables

Every boot poll also collects a bounded read-only `adb devices` result and derives a closed-vocabulary transport state from the existing boot-property query. Each `SDK_PROBE_BOOT_POLL` line is diagnostic-only, at most 1 KiB, with a hard ceiling of 128 records. Device serials, raw stdout/stderr and arbitrary values are never printed. The extra query uses at most the original deadline's remaining time, capped at one second plus at most one second of diagnostic-client cleanup. It cannot install or invoke the SDK, extend the configured 240-second boot deadline, retry the server-start operation, or create a passing acceptance result. The original emulator arguments, hardware-only requirement, test assertions and teardown calls remain unchanged.

The inherited limitation concerning unverified ADB-server teardown remains explicitly reported; R06 does not silently claim that additional cleanup has been validated. All six flags remain false. The exact R06 file inventory requires Owner approval and independent review before publication or execution.

## R07 deprecated-home correction and bounded teardown

R07 removes `ANDROID_SDK_HOME`, including an inherited value, instead of setting the deprecated variable. `HOME`, `ANDROID_USER_HOME` and `ANDROID_EMULATOR_HOME` retain their shared disposable location. Startup rejects a reintroduced deprecated setting before executing ADB.

Teardown now requests only `adb kill-server` using that same validated isolated environment and pinned executable, with a five-second timeout. A single one-second connection check to the fixed namespace-local default ADB endpoint must then return connection-refused before shutdown is reported verified. It sends no ADB command and cannot start a daemon. A still-open or indeterminate listener is never treated as success. Unconfirmed cleanup fails an otherwise successful run and does not mask an existing boot/runtime error. A failed pre-launch startup/key check also requests this bounded cleanup before re-raising its original failure. No key content or command output is exported.

The required local compatibility check used the already verified Windows CLI19 and Java17 with the R07 home environment in an isolated metadata fixture. SDK discovery actually passed, with all six exact package IDs and no warnings. Actual AVD configuration returned an error because that deliberately minimal fixture contains no system-image payload; the roughly 4 GiB image was not copied or executed. This is retained as an unverified AVD/platform boundary, not a passing fixture or proof of a Linux emulator boot. The installed tools and original SDK packages were not modified. No network downloads, emulator, ADB server or native SDK ran in that check.

The startup/authorization explanation remains an unproven hypothesis. R07 does not change the original emulator arguments, KVM/network restrictions, boot deadline, SDK acceptance assertions or add retries. The revised exact inventory still requires Owner approval and independent clearance; all six flags remain false.
