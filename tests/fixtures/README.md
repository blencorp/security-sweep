# Test fixtures: intentionally vulnerable

The projects in this directory declare packages or runtimes with **known critical vulnerabilities on purpose**. They are the known-answer inputs for security-sweep's tests. Nothing here is installed, imported or shipped with the skill.

Security scanners will flag these files. That is expected. `socket.yml` excludes this directory for Socket. Please do not open issues or "fix" PRs for these alerts.

`cipher-sweep/` holds sample projects for cipher-sweep. `cipher-sweep/app` uses weak and quantum-vulnerable cryptography on purpose: SHA-1, MD5, Triple DES, RSA, ECDH and TLS 1.2. Its `certs/` contain only a self-signed test certificate and an ML-DSA public key; the matching private keys were discarded when they were generated. `cipher-sweep/decoy` must produce no findings. Tests that need a private key create one at run time, so none is committed.
