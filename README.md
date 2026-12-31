# Public native SDK compatibility audit

Source-only review bundle. No workflow has run. Do not publish or execute until independent source/workflow, pricing, licensing and advisory-snapshot review is complete.

The compatibility patch changes four UniFFI workspace pins and one direct runtime dependency pin from 0.31 to 0.32.2. This is an uncompiled port seed, not proven compatibility. Existing MPL-2.0 generator source notices are preserved; modified source/patch remains available under the applicable MPL terms. Matrix Rust SDK and wrapper licensing must be included before redistributing binaries. The audit stage produces no native SDK or application artifact, no signing and no deployment.

Only official public source pins, compatibility patch and a manually triggered audit workflow belong here. No application source, account identifiers, credentials, private review records or customer data. No Actions cache or artifact upload. Resolved dependency lockfiles and audit output are emitted only as public source-review logs. Native SDK compilation must be a later separately reviewed workflow after exact locks and audit results clear. Both review flags are deliberately false.


Revision R02: targeted UniFFI 0.31.2 to 0.32.2 lock update only. The lock comparison rejects all unrelated version/source/checksum changes and unreviewed additions/removals. A rejection is a review blocker, never silently accepted. Official RustSec main ancestry independently recorded locally. Full MPL-2.0 and Apache-2.0 licenses included, original generator notice preserved. Audit runner changed to macos-26, exact Xcode 26.2 presence required; compilation remains disabled. No audit or cloud run has occurred.

Licensing: exact pinned Matrix SDK and wrapper trees each contain a root LICENSE and no NOTICE-named file. Both original LICENSE files are included under licenses/; the complete official MPL text supplements the unchanged generator notice. Tree and source hashes are retained in the independent review evidence. No upstream NOTICE content was invented or suppressed.
