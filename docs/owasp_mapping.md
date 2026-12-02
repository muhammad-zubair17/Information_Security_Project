# OWASP Mapping (running table)

| Security measure | CIA goal | OWASP item | Where |
|---|---|---|---|
| Secrets in .env, app refuses to start without SECRET_KEY | Confidentiality | Cryptographic Failures | app/config.py |
| HttpOnly + SameSite session cookie, 15 min expiry | Confidentiality | Authentication Failures | app/config.py |
| Debug mode off when SECURE_MODE=1 | Confidentiality | Insecure Design | run.py |
| 10 MB request size limit | Availability | Insecure Design | app/config.py |
| Parameterised SQL only | Integrity | Insecure Design | app/db.py |
| Server-side role check on every request, role re-read from DB each time | Confidentiality | Broken Access Control | app/auth.py |
| Admin has no evidence access (least privilege) | Confidentiality | Broken Access Control | app/auth.py |
| Password hashing (salted), only hashes stored | Confidentiality | Cryptographic Failures | app/seed.py |
| Account lockout after 5 failures | Availability | Authentication Failures | app/auth.py |
| Generic login error + constant-time dummy hash | Confidentiality | Authentication Failures | app/auth.py |
| Fresh session on login, JSON-only login (CSRF defence) | Confidentiality | Authentication Failures | app/auth.py |
| Per-route and global rate limiting | Availability | Insecure Design | app/security/throttle.py |
| Server-side input validation | Integrity | Insecure Design | app/auth.py |
| Security events logged (failures, lockouts, denials, throttling) | Integrity | Logging and Monitoring Failures | app/security/events.py |
| Security headers (nosniff, DENY, CSP, no-store) | Confidentiality | Insecure Design | app/__init__.py |
| Cascade encryption AES-256-GCM then ChaCha20-Poly1305, two independent keys | Confidentiality | Cryptographic Failures | app/security/confidentiality.py |
| Case ID authenticated in both layers (blob cannot be moved to another case) | Integrity | Software and Data Integrity Failures | app/security/confidentiality.py |
| Shamir 2-of-3 master secret, shares sealed per official | Confidentiality | Broken Access Control | app/security/confidentiality.py |
| Custody-bound key (HKDF of master + custodian DH + case ID), rotated on handover | Confidentiality | Broken Access Control | app/security/confidentiality.py |
| Private keys encrypted at rest with scrypt, unlocked in RAM only per session | Confidentiality | Cryptographic Failures | app/security/keystore.py, app/seed.py |
| Vetted libraries only, no home-made cipher | Confidentiality | Cryptographic Failures | requirements.txt |
| Merkle tree over 64 KiB chunks, tamper check names the exact chunk | Integrity | Software and Data Integrity Failures | app/security/integrity.py |
| Dual hashing: SHA-256 and SHA3-512 over every file | Integrity | Cryptographic Failures | app/security/integrity.py |
| Leaf/node domain separation, no duplicate-leaf padding | Integrity | Software and Data Integrity Failures | app/security/integrity.py |
| Stored fingerprint checked for self-consistency | Integrity | Software and Data Integrity Failures | app/security/integrity.py |
| Constant-time hash comparison | Integrity | Cryptographic Failures | app/security/integrity.py |
| Hash-chained custody ledger (each entry includes previous hash) | Integrity | Software and Data Integrity Failures | app/security/ledger.py |
| Ed25519 signature on every ledger entry | Integrity | Software and Data Integrity Failures | app/security/ledger.py |
| Handover needs sender AND receiver signatures, refused otherwise | Integrity | Broken Access Control | app/security/ledger.py |
| Supervisor-signed Merkle checkpoints detect truncation and history rewrite | Integrity | Software and Data Integrity Failures | app/security/ledger.py |
| Verification names the exact bad entry and reason | Integrity | Logging and Monitoring Failures | app/security/ledger.py |
| Signing keys encrypted at rest, unlocked in RAM only per session | Integrity | Cryptographic Failures | app/security/signing.py |
| Serialised ledger writes (BEGIN IMMEDIATE) | Integrity | Insecure Design | app/security/ledger.py || Systematic 3-of-5 Reed-Solomon shards, per-shard verification, reconstruction and repair | Availability | Insecure Design | app/security/availability.py |
| Two distinct approvals per download or handover, expiring single-use request | Confidentiality | Broken Access Control | app/routes/evidence.py |
| Signed evidence metadata and atomic custody updates | Integrity | Software and Data Integrity Failures | app/routes/evidence.py |
| Role-filtered evidence listing and restricted security event console | Confidentiality | Broken Access Control | app/routes/dashboard.py |
| Signed request preview identifies the file, requester and proposed receiver before approval | Integrity | Insecure Design | app/routes/dashboard.py |
| Supervisor verification checks the ledger, evidence records, ciphertext and shard health | Integrity + Availability | Software and Data Integrity Failures | app/routes/dashboard.py |
| Repeatable verification of rate limiting, chunk-level tamper detection, and two-shard recovery | Integrity + Availability | Verification of existing controls | attacks/demo.py |