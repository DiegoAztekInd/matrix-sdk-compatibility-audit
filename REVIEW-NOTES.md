# Public native SDK compilation R03 — independent execution review checkpoint

No SDK or application has been compiled by this recipe yet. The workflow-review, SDK-compilation and publication flags remain FALSE; each platform-specific clearance remains FALSE. Dependency audit, cargo-ndk source/lock audit and repository release-safeguard flags are independently cleared TRUE.

## Exact source and lock materials
- Matrix Rust SDK0.20.1 commit055c87000efdc164df188bed3395ac65df9819f9; original lock fdbc4a79530b756aef874eef059d5723c4eb6ac0329b846f5d42051ab98e3f2e; reviewed security lock0feb4d48808f922933e5970ede042a427ed9f69673794f2f147fa746f2220ec5.
- Generator f67d13e741141c5ddfd7ffb6176311fde8da3259; UniFFI0.32.2 source port patchd0baa4722180b99e939c240ac5a2d98b4b1025832fd2a046ecb242aaf3bcf962; reviewed lockd86431c889739f35390891cb9bd05c5c048a04cf72e595a7e932a61936b72871.
- Public wrapper fb1204910ac43de120955ea56a84a170db5d0ba1; original config checksumc6d4c9b355ab8695cffa56e05a51238090bdc4e9205108e96093e46747e8d61d.
- cargo-ndk4.1.2 source checksum903cc87cda6ab7a2ff82a74065e1c2ae5baa869546b32eb4aacabcc6ed5a670f; original lock94c8fd9b0269546b838bc75bc62308d8cdc51e8b8dbfc652b12c84615a54984e; reviewed security locke6fddf2336ef8584dda1e76875b5adeeebf436d01d32294dedcedaaf310da425. Verify original first, then hash/copy the reviewed lock before locked installation.
- Source Rust1.96 manifest, cargo-audit0.23 source and advisory snapshot remain pinned in sdk-compile-pins.json. SDK/generator audit commita52860c7ff88970bca2dc33803818a7ede0992a9; tool audit commitbc36529a182f6e83818c64424bb797a333c2218e.

## Corrections and boundaries
Use the wrapper canonical config-driven native build, regenerate native bindings and module glue, and remove only stale generated output in the disposable checkout. Preserve default features and explicitly select matrix-sdk-ffi/rustls-aws-lc-rs in both host and mobile builds. SDK0.20.1/reqwest0.13.5 source enables AWS-LC provider selection; do not apply the obsolete Ring patch. Real TLS/provider integration remains to be exercised later.

Android27.3/API24 linker, CC and AR settings precede canonical compilation; global16KiB Rust flags are exported before the generator invokes Cargo. Check ELF machine, power-of-two load alignment and offset/address congruence, system-only dependencies and API24 stub symbol availability.

iOSXcode26.2 targets three original slices with deployment target15.1; check every archive member platform/minimum OS and ship exactly one canonical wrapper/build/RnMatrixRustSdk.xcframework. Kotlin source is generated at android/src/main/java. Copy the original wrapper podspec, React Native config and licence. Do not invoke upstream npm hooks or downloaders.

Use already pinned TypeScript5.9.3 to syntax-transpile wrapper source into explicit CJS/ESM entrypoints. This is NOT semantic typechecking. Preserve source type entrypoints and generated module configuration. Package the two matching local runtime identities and remove obsolete downloader/build-only dependencies and scripts. Include the bundled native build directory in package files. Platform archives must later be independently verified and merged consistently before consumer integration; these outputs are not application-ready approval by themselves.

Compare host/mobile metadata checksum maps and all defined UniFFI/FFI exports for every original mobile slice. Execute host checksum constants only against the freshly built host SDK. This does not execute phone binaries or establish physical-device correctness. Verify explicit loadUserReceipt presence. Recheck reviewed locks after the build.

Record tool versions, per-file hashes, declared SDK/generator/build-tool dependency inventory and unsigned source-build provenance. Publish only in the approved public SDK repository: create a unique sdk-* tag at the exact workflow SHA, create a draft prerelease, upload assets, verify server digests/size/target, then publish and require immutable=true. Never move/reuse a tag or overwrite assets. Failed drafts remain for review. No Actions cache/artifact storage, application source, signing, EAS credits or live-service access.

Official immutable release guidance: https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases

## Validation status
65 local unit tests and two standalone fixture/static checks passed, with zero failures/skips. They cover workflow boundaries, approval bypass negatives, target API/checksum mismatches, Android system/API checks, iOS metadata, ELF checks, immutable asset verification, canonical config preservation and fictional wrapper JS packaging. Raw validation evidence is preserved separately. They are not native compilation, actual generated-output semantic typechecking, device execution or real Matrix runtime evidence.

All three resolved dependency locks have zero vulnerabilities and zero registry lookup errors under the reviewed snapshot. SDK/generator unmaintained warnings were independently accepted for controlled beta and remain production tracking items; the tool audit has no warnings. Independent Android and iOS workflow clearance is still required before execution. Consumer source/configuration and live services are outside this recipe.
