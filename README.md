# Hybrid PKI via RSA-4096 and GGH Lattice Signatures for SCADA

A modular educational prototype combining RSA-4096, experimental GGH lattice signatures, X.509 PKI, and a simulated SCADA receiver. The dimension-16 GGH implementation is a teaching implementation, not a production post-quantum security guarantee.

The local project includes Person 3 security controls and separate sender/receiver applications. See [the security review](docs/security-review.md) for verified behavior and remaining limitations.

The app-mode consoles now show actual command receipts: open/close and pump outcomes, current simulator readings for `STATUS`, and explicit rejection reasons. The full dark workstations retain TCP/mTLS diagnostics, keys and certificate controls, attack validation and audit logs; the sender also keeps confirmed replies in its command history. See [command receipts and console verification](docs/command-receipts.md).

For a repeatable build, full registered test run, and script syntax checks:

```powershell
.\scripts\verify.ps1
```

The receiver application requires mTLS credentials and refuses plaintext fallback. Generate demo fixtures with `.\scripts\generate_test_certs.ps1` when setting up a fresh local copy. Test private keys remain excluded from Git.

---

## 1. Architectural Overview & Team Separation

| Folder | Purpose |
| --- | --- |
| sender/ | Sender UI, TCP client, machine list, storage and sender tests |
| receiver/ | Receiver desktop app and dashboard |
| Person1/crypto/ | RSA, GGH and hybrid signing |
| Person2/ | Certificates, CA, identity and revocation |
| Person3/scada/ | Command validation, roles, replay protection, audit and PLC simulator |
| common/, integration/ | Shared helpers and integration code/tests |
| scripts/, docs/ | Tools, packaging, tests and guides |
| build/ | Binaries and saved app data |
| pki_test_certs/, dist/ | Local demo identities and exported ZIPs |

---

## 2. Module Responsibilities

### Person 1: Cryptography & Sender GUI
- **RSA-4096**: OpenSSL EVP implementation with RSA-PSS padding and SHA-256 digest.
- **GGH Lattice Signature**: Reference hash-and-sign lattice implementation over dimension-16 lattices using Babai closest-vector round-off with private short basis and public bad basis.
- **Hybrid Signing**: Dual signature generator and verifier combining RSA-4096 and GGH lattice signatures into a canonicalized SCADA `CommandEnvelope`.
- **Networking & Framing**: Custom TCP framing using 4-byte big-endian length prefix.
- **Hawk PKI Messenger GUI**: Native Windows C++ bridge + modern dark-mode responsive desktop interface with machine management, keypair generation, and real-time command transmission.

### Person 2: PKI & Certificate Infrastructure
- **X.509 Certificate Authority**: `X509CertificateAuthority` generates RSA-4096 CA keys, self-signed root certificates, and signs CSRs for authorized SCADA identities.
- **Certificate Validation**: `CertificateValidator` performs strict X.509 certificate chain validation against trusted root CA bundles and checks certificate revocation lists (CRL).
- **Identity Mapping**: `CertificateIdentityMapper` extracts SHA-256 certificate fingerprints and maps authenticated certificates to authorized SCADA device/user IDs.
- **Revocation Management**: `RevocationManager` manages in-memory and persistent on-disk hexadecimal serial number blacklists.

### Integration: Hybrid PKI Bridge (`hybrid_pki_bridge`)
- **Identity-to-GGH Key Binding**: An RSA X.509 certificate certifies only the RSA public key. In hybrid post-quantum cryptography, an active adversary could substitute an arbitrary GGH public key while reusing a valid RSA certificate. `HybridDeviceBinding` establishes a verifiable cryptographic link between:
  1. SCADA Device Identifier (`device_id`)
  2. Person 2 X.509 Certificate Fingerprint & Serial (`x509_fingerprint`, `certificate_serial`)
  3. Person 1 GGH Lattice Public Key Fingerprint (`ggh_fingerprint`)
- **5-Step End-to-End Verification Pipeline**:
  1. *Chain Validation*: Verifies the device's X.509 certificate against the trusted Root CA bundle using `CertificateValidator`.
  2. *Revocation Check*: Confirms the certificate serial has not been blacklisted via `CertificateValidator`.
  3. *Identity Mapping*: Verifies the certificate fingerprint maps to an authorized device via `CertificateIdentityMapper`.
  4. *Lattice Binding Check*: Confirms the presented GGH public key strictly matches the registered GGH key bound to this device identity (preventing key substitution attacks).
  5. *Dual Signature Verification*: Verifies both RSA-4096-PSS and GGH lattice signatures via `hybrid_pki::hybridVerify`.

---

## 3. Quick Start (Windows)

### Automated Setup and Build
Extract into any writable Windows project folder. The idempotent setup detects or installs CMake, 64-bit MinGW-w64 GCC 11+, OpenSSL Dev and Edge, builds all targets, and runs all test suites. Matching keys and saved app data are preserved:

```powershell
.\setup.ps1
```

To share source, saved state and matching local demo identities, close both apps and run `./scripts/package-project.ps1`. Send the ZIP from `dist`; your teammate extracts it and runs setup followed by `runall.ps1`. Use `-SourceOnly` for a fresh source-only ZIP. Builds, keys, local histories and ZIP bundles stay out of Git. See [portable setup](docs/portable-setup.md) for prerequisites, saved-data locations and two-laptop setup.

### Launch GUI
Use these three launchers from the project root. Each opens the existing binaries from the shared `build/` directory with hidden consoles. They never run setup, download dependencies, configure CMake, build, or run tests:

```powershell
.\runall.ps1    # Sender + Receiver
.\run_s.ps1     # Sender only
.\run_r.ps1     # Receiver only
```

Run `.\setup.ps1` explicitly after extracting/moving the project or changing source. If binaries are missing, launchers display this instruction and stop.

---

## 4. Manual CMake Build & Test

```powershell
# Configure
cmake -S . -B build -G "MinGW Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_CXX_COMPILER="C:/mingw64/bin/g++.exe" `
  -DCMAKE_MAKE_PROGRAM="C:/mingw64/bin/mingw32-make.exe" `
  -DOPENSSL_ROOT_DIR="C:/Program Files/OpenSSL-Win64"

# Compile all modules in parallel
cmake --build build --parallel

# Execute all registered test suites
ctest --test-dir build --output-on-failure
```

---

## 5. Test Suites

The project registers 18 test suites spanning all modules. The original core suites are listed below; additional SCADA tests cover RBAC, replay protection, command validation, logging, attack simulations, the PKI bridge, security regressions, and real TCP/mTLS sender-receiver integration.

| Test ID | Test Target | Module | Description |
|---|---|---|---|
| 1 | `test_rsa` | Person 1 | RSA-4096 keygen, PSS signing, verification, and tamper rejection |
| 2 | `test_ggh` | Person 1 | GGH lattice keygen, Babai closest vector signing, and verification |
| 3 | `test_hybrid` | Person 1 | Dual signature composition and independent verification |
| 4 | `test_framing` | Person 1 | 4-byte big-endian framing, chunked reads, and buffer overflow bounds |
| 5 | `test_http_bridge`| Person 1 | Localhost HTTP bridge, REST APIs, and UI asset routing |
| 6 | `PKI_Tests` | Person 2 | PKI manager initialization, certificate issuance, and metadata validation |
| 7 | `X509_Tests` | Person 2 | X.509 chain verification, expired cert rejection, wrong CA rejection |
| 8 | `X509_CA_Tests` | Person 2 | CSR issuance, authorized CN/SAN verification, and persistent revocation |
| 9 | `test_integration`| Integration | 22 assertions: Happy path, tamper detection, GGH key substitution attack, revocation enforcement |
