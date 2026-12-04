# Moving, sharing and setting up the project

This is a Windows desktop project. Extract it into a writable folder, open
PowerShell there, and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\setup.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\runall.ps1
```

Setup detects CMake 3.25+, 64-bit MinGW-w64 GCC 11+, OpenSSL Dev and Microsoft
Edge. Missing dependencies are installed through their exact winget package IDs.
First setup needs internet access; package installers may request Windows admin
approval. If winget is missing, install Microsoft App Installer first. Existing
dependencies can be reused with `setup.ps1 -SkipInstall`.

Use `run_s.ps1` for Sender only, `run_r.ps1` for Receiver only. All three launchers
only start existing binaries from the shared root build. They never invoke setup,
install dependencies, build or run tests. Run setup explicitly after extracting or
moving the project, changing dependencies, or editing source. CMake receives the discovered local paths; old generated metadata
is cleared without deleting saved app data. Compiler/OpenSSL DLLs are deployed
beside the executable. Custom installations can be selected through
`SCADA_TOOLCHAIN` (the directory containing `bin/g++.exe`) and `OPENSSL_ROOT_DIR`.

## What is preserved

| Location | Contents |
|---|---|
| `build/sender_data` | Machines, messages/receipts and sequence counter |
| `build/receiver_data/plc_state.dat` | Simulator state and actuator execution count |
| `build/receiver_data/audit_state.dat` | Security totals and latest 100 audit events |
| `pki_test_certs` | Matching local demo RSA/GGH identity, CA and revocations |

Repeated setup retains matching private keys, sender history, receiver state and
audit data. It renews expiring demo leaf certificates and updates server IP SANs
using the existing matching key and CA. Missing/incompatible leaf fixtures are
reissued; a mismatched key/certificate pair or missing existing CA signing key
stops setup instead of silently replacing trust. Never delete the entire build
folder if you want its saved data. Normal setup only clears generated metadata.

Replay protection and socket/listener statistics remain per process; they are
not reconstructed from old command history. The PLC remains a simulator.

## Create the teammate ZIP

Close both app windows, then run:

```powershell
.\scripts\package-project.ps1
```

The ZIP in `dist` includes source, saved app data and the matching local demo
keys. It excludes compiled binaries, CMake caches, browser profiles, logs and
Git metadata. This bundle contains demo private keys: share it with your trusted
teammate. Extract before running setup; do not run scripts inside the ZIP viewer.
For a fresh source-only bundle, use `-SourceOnly`; setup will create fresh local
credentials and initial state.

For both apps on one laptop, select a receiver at `127.0.0.1:5020`. Existing
saved machine IPs are preserved, so update those if a laptop's address changes.
For two laptops, share matching demo identity material, run setup on the receiver
to include its current IP in the server certificate, and configure the sender
with that receiver IP. TCP 5020 must be permitted on the intended private LAN.

## Git upload

Commit the source, tests, CMake files, scripts and docs. `.gitignore` excludes
all build folders, private keys, generated local certificates, saved runtime
data, browser profiles, logs, IDE files and ZIP exports. The fixed public-only
Person2 certificate fixtures intentionally remain source files for tests.
Public Git clones start fresh; personal histories and private demo identities
are transferred by the teammate ZIP, not by Git.

```powershell
git status --short
git diff --cached --stat
```

Do not use `git add -f` for ignored credentials or bundles. This change does not
remove secrets from existing Git history; no private key is currently tracked
in this workspace.
