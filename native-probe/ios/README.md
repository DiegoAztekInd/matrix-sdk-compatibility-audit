# Official Matrix iOS linkage probe — proposal only

No publication, workflow execution or dependency acquisition is authorized by these files.
The exact public inventory requires Owner approval first.

This generic probe contains no application code, identifiers, accounts, server URLs,
credentials or organization data. It pins Element's Swift package at
178508a6f05dba697b008500b82788c464104955 (26.12.17), whose Package.swift pins
XCFramework SHA-256 98476b4273fbaa0f28135c6eabbaf3488f9aa7ed63c6055a3af3baf4789fc097.
The referenced SDK source is 997dd25af8db25ae7464a55f9bef20052bfb8185.
Dependency sources and binary remain locally bundled by SwiftPM; no SDK source or
binary is republished by this proposal.

The no-network simulator test calls the genuine ClientBuilder constructor/free
path. Additional functions type-check public unthreaded/main receipt scopes and
nullable media progress signatures but do not exercise network behavior.

Required zero-cost cloud target after approval: public standard macos-15 ARM64,
Xcode 26.2, available iOS 26.2 simulator. Explicit architecture and toolchain checks
fail closed. Actual runner capacity has not been verified. No application build
credit, signing identity, account or TestFlight submission is involved.

This proves official Swift SDK import/link/load only. It does not replace the
mandatory actual Expo module linkage test, complete bridge tests, TypeScript
validation or physical messaging acceptance. The private Expo bridge is excluded.
No native compilation or simulator execution has occurred locally.
