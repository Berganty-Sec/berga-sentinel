# C0.6 baseline candidate

Private branch, no push/deploy/main integration. Human final review pending.

Retry v2 is unchanged: confirmed Win32 32/33 only during CreateFile opening;
ACL, ambiguous PermissionError, reads/closes and later native operations do not retry.
Original C0.4 cause NOT PROVEN. Successful stress is not proof of absence of defects.

Original BEFORE rule/engine bytes and IDs retained; frozen v1 queue protected.
Unrelated EOL-only preparation changes removed, including neighbors.py.
A real autocrlf=true checkout initially changed every compiled asset: frontend/**
now preserves bytes, as do source resources, locks and attestations. Clean checkout
build and third Windows wheel matched earlier builds without altering canonical main.

Verified locks: Windows 3.12/3.14 include runtime, dev and setuptools build backend;
Ubuntu 3.12 includes runtime and build tools, not Windows-only dev/audit profile.
Every selected artifact was compared to the official PyPI HTTPS SHA-256.
Attestation approved=true denotes delegated TECHNICAL admission, explicitly not human
approval. validated_clean_checkout refers to recorded isolated source/wheel proofs.
It is a structural guard, not a signed authority or deployment permission.

Active CI preserves Windows 3.10/3.11/3.13 test and public dependency-audit gates;
these remain online/unlocked and unverified locally. Validated 3.12/3.14 and Linux
profiles use exact hashes, with frontend and genuine synthetic HTTPS/UDS gates.
Workflow definition does not establish GitHub Actions success. No push occurred.

C0.4 cache filenames based only on the first WHEEL tag hid dual-Python distributions;
correct official aliases and a new filename/metadata/tag guard prevent recurrence.
Linux harness fixes retain all assertions and existing skips; no new skips added.

To reproduce after review, create a clean checkout and a new venv. Install the matching
requirements/*lock.txt with --require-hashes --only-binary=:all:. For offline use,
add --no-index --find-links APPROVED_WHEELHOUSE. Install project with --no-deps
--no-build-isolation. Run python -B tests/run_offline.py, node frontend/build.mjs,
node --test frontend/core.test.mjs, and (Ubuntu lab) tests/gateway_uds_lab.py.
Do not run lab server scripts against operational data or expose public listeners.

Pending: full Windows 3.10/3.11/3.13 runtime matrix, actual GitHub Actions run,
external IdP, physical mobile validation and operational deployment approval.
Historical raw-source IDs differ from LF-normalized sources: review version/transition
semantics before main merge, never silently reinterpret existing persisted analyses.
