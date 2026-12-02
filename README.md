## Evidence Locker

Evidence Locker is a Flask and SQLite application for storing digital evidence and recording its chain of custody. The dashboard supports uploads, approved downloads, custody handovers, integrity verification, storage repair, and a live security console.

### Run an existing checkout

From the repository root in Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe run.py
```

Open http://127.0.0.1:5000/. The demo usernames and passwords are in the local file `instance/demo_credentials.txt`.

### First-time setup on Windows

Use this section for a fresh clone. User seeding generates new passwords and keypairs, so run it once before storing evidence.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -c "from pathlib import Path; import secrets; Path('.env').open('x').write('SECRET_KEY=' + secrets.token_hex(32) + '\nSECURE_MODE=1\n')"
.\.venv\Scripts\python.exe seed_users.py
.\.venv\Scripts\python.exe run.py
```

The `.env` creation command uses exclusive creation to protect an existing key. If you already have a configured `.env`, skip that command.

### Dashboard workflow

1. Sign in as `investigator1`, enter a case ID, and upload a file.
2. Select the file and start a download or handover request.
3. Two distinct share-holding officials review the request and return approval tokens. The seeded officials are `investigator1`, `supervisor1`, and `court1`.
4. For a handover, the proposed receiver also reviews and accepts the transfer.
5. The current custodian pastes the approvals into the dashboard and completes the request within five minutes.
6. A supervisor can inspect the timeline, verify all evidence, and repair recoverable shards. Supervisors and administrators can view the security event console.

Use separate browser profiles for simultaneous accounts. Tabs in the same profile share a login session.

### Security mechanisms

| Area | Implementation |
|---|---|
| Access control | Server-side role checks, session expiry, account lockout, and per-IP throttling |
| Confidentiality | AES-GCM and ChaCha20-Poly1305 encryption, 2-of-3 secret sharing, and custody-bound key wrapping |
| File integrity | SHA-256 and SHA3-512 fingerprints, with a Merkle tree over 64 KiB chunks |
| Chain of custody | Signed hash-linked entries, dual-signed handovers, and supervisor checkpoint support in the ledger module |
| Availability | Reed–Solomon storage across five simulated nodes, recoverable from any three valid shards |

The five storage nodes are directories on one machine. The recovery demo models individual shard loss. A full disk failure would affect all five directories. The demo uses local HTTP and runs as a single Flask process with an in-memory unlocked-key cache.

### Checks and demo

Run `check_step2.py` through `check_step8.py` with the project's virtual-environment Python. To run the final demonstration:

```powershell
.\.venv\Scripts\python.exe -m attacks.demo
```

The demo compares rate limiting with `SECURE_MODE` off and on, identifies a changed file chunk, and restores two missing shards. It uses temporary data.

See `docs/owasp_mapping.md` for the project’s control mapping.