# Local security and reliability review

Date: 30 October 2026. Scope: the local Person 1 + Person 2 + Person 3 project, sender HTTP bridge, receiver application, and registered CMake tests. Existing local changes were preserved; nothing was pushed to GitHub.

## Changes and evidence

| Area | Result |
| --- | --- |
| Privilege escalation | The production bridge derives roles from registered profiles/server policy, rather than the envelope's claimed role. An operator claiming admin is rejected. Unknown users have no default operator permissions. |
| Timestamp integrity | Freshness uses the timestamp covered by the signature. Numeric and strict UTC ISO timestamps are supported. Invalid dates, overflow, trailing data and mismatched numeric/UTC representations are rejected; receiver decoding never substitutes the current time. |
| Unsigned arguments | Legacy signatures authenticate command, timestamp and sequence only. Nonempty separate parameters are rejected. The executed target must match the local PLC. A future versioned protocol must sign any additional execution metadata. |
| Concurrent replay | Freshness validation, recording and PLC execution are serialized in the bridge. Eight simultaneous submissions of one sequence execute exactly once in the regression test. |
| TLS configuration | An enabled mTLS server requires a server certificate, key and trusted CA. The receiver application refuses an implicit downgrade to plaintext. |
| TLS identity | The actual peer certificate's full SHA-256 fingerprint must map to a registered identity. A claimed envelope identity must match the authenticated peer identity. |
| Local dashboard APIs | Sender and receiver share bounded HTTP parsing, complete body reads, JSON POST requirements, Host/Origin/Fetch Metadata checks, duplicate-header and transfer-encoding rejection, socket timeouts, response write loops, and browser security headers. Unrelated origins receive no CORS permission. |
| Receiver lifetime | Active network workers are tracked, sockets are shut down and workers joined before TLS context destruction. Completed workers are reaped. Concurrent active clients are capped at 32. Statistics increments/snapshots are synchronized. |
| Test reliability | Four legacy suites now return failure exit codes when checks fail. The previously unregistered bridge attack suite is enabled, with corrected revocation fixture location and coherent timestamps. |

Six new authorization/timestamp/configuration regression checks were observed failing before their fixes. A live HTTP cross-origin mutation test was also observed failing before hardening. The existing TCP, HTTP and mTLS tests initially failed inside the network-restricted execution sandbox and passed when allowed to access localhost normally.

Run `scripts/verify.ps1` from an environment that permits localhost sockets. It configures/builds the project, runs all 18 registered CTest suites with a timeout, parses PowerShell scripts, and checks JavaScript syntax when Node is installed. This checks compiled applications and network flows; it is not a complete manual browser/GUI acceptance test or an independent penetration test.

## Remaining limits

- **Educational cryptography:** GGH-16 is experimental and must not be represented as production post-quantum protection. Production migration needs a reviewed standard algorithm and implementation, such as [NIST ML-DSA (FIPS 204)](https://csrc.nist.gov/pubs/fips/204/final). RSA-PSS and TLS do not make the experimental lattice component secure.
- **Demo trust material:** The demonstration uses local fixture certificates and operator keys, and the dashboard can intentionally generate signed test scenarios. Production requires independently provisioned identities, public-only receiver key material, protected sender private keys, and removal/isolation of test execution endpoints. Sharing a demo folder between two laptops also requires matching GGH fixture material.
- **Replay persistence:** Nonces are held in memory. Restarting the receiver loses replay history; a captured command still within its time window can be replayed after restart. Durable per-identity replay state is needed for production.
- **Alternative validators:** The older `Person3/scada/CommandValidator.*` and `Person3/scada/command/command_validator.*` helpers are demonstration paths, not equivalent substitutes for the hardened `HybridPKIBridge`. They do not provide the same complete identity binding guarantees. The runnable receiver uses the bridge.
- **Public-key storage tests:** The public-key serialization API remains unfinished. The registered test suite covers signing and verification.
- **Protocol/parser scope:** JSON command extraction and several dashboard request handlers still use handwritten field extraction. JSON is not a complete hybrid-signature wire format. Use the bounded binary signed transport for the demonstrated sender/receiver path; a strict schema/parser is required before broadening deployment.
- **Deployment:** No physical PLC, two-laptop LAN deployment, browser interaction pass, sanitizer/fuzz campaign, or complete dependency advisory audit was performed. Private-key filesystem permissions, firewall policy, denial-of-service behavior and dashboard handler lifecycle/concurrency need separate deployment review. The installed OpenSSL runtime reports 4.0.2; a version string alone is not an advisory assessment.

The mTLS verification flags follow [OpenSSL's peer verification documentation](https://docs.openssl.org/3.3/man3/SSL_CTX_set_verify/). Passing tests provide evidence for the covered behaviors, not a claim that the entire project is vulnerability-free.
