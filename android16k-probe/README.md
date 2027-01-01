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
