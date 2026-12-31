# R06 bounded UniFFI 0.32.2 correction — independent compilation review

Not an application candidate freeze. No application build authorization.

The 38 R05 compiler errors map exactly to 23 FFI shape/borrowing errors, 5 literal representation errors, 1 enum discriminant error, 5 loader/configuration/metadata errors and 4 new Box/Set/EmptySet exhaustiveness errors. See ../evidence/R06-ERROR-ROOT-CAUSE-MAP.json for each diagnostic.

Corrections: use direct FfiType values, direct Literal values and computed enum discriminants; use the public BindgenPathsLayer interface and GlobalConfig defaults. Keep cargo_metadata 0.19 local and map only crate roots, reproducing upstream cargo_metadata.rs target exclusions. No cross-version Metadata conversion, dependency addition, or lockfile change. Explicit legacy config override and per-crate pipeline settings remain separate.

Box/Set generation now returns named errors. No guessed Box/Set converter is included. The earlier experimental TypeScript converters are excluded; runtime and C++ sources remain byte-identical to upstream. EmptySet/default exhaustiveness is explicit. Enum wire templates remain unchanged (1-based i32 tags), while displayed discriminants use UniFFI's resolved literal values.

Seven new Rust tests cover signed/unsigned discriminants, 64-bit defaults, new default expressions, crate-root path resolution, config precedence, and Box/Set refusal. These tests have NOT run locally: no approved local Rust toolchain. Workflow already compiles generator CLI and runs ubrn_bindgen unit tests before building SDK outputs. This checkpoint requests an independently reviewed compilation attempt, not final SDK integration clearance.

LF-only patch passes git apply --check against exact f67d13e741141c5ddfd7ffb6176311fde8da3259 archive; every applied changed file matches working source bytes. Use core.autocrlf=false core.eol=lf during reproduction. Reviewed SDK/generator/cargo-ndk security locks unchanged from R05. All workflow flags remain closed pending independent clearance.

Official references retained locally: uniffi_bindgen-0.32.2/src/pipeline/general/nodes.rs (TypeNode/FfiType/Literal/Enum), general/enums.rs (computed discriminants), cargo_metadata.rs (target/root selection), bindgen_paths.rs (first-added layer precedence), global_config.rs and BindgenLoader constructor.

Outstanding acceptance: actual Rust compiler results, real generated declarations and app semantic validation, complete fixture/official Kotlin or Swift equivalence, and assessment of raw-byte/renamed-object paths. Do not claim these pass from unit/source inspection. No extended C++/ABI port after this cycle without Owner decision. No downgrade, messaging removal, native app compilation, EAS credit or protected Build 036 change.
