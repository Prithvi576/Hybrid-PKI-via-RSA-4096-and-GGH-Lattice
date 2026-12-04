Local demo certificates and private keys are generated here by `setup.ps1`.
They are intentionally excluded from Git. Matching existing keys, identities
and revocations are preserved by repeated setup. Public, fixed Person2 test
fixtures remain in `Person2/pki_test_certs`.

The default `scripts/package-project.ps1` ZIP includes this local demo identity
and the saved sender/receiver data for sharing with your trusted teammate.
Use `-SourceOnly` for a source-only ZIP that provisions fresh credentials on setup.
