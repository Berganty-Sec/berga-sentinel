# H1-B candidate checkpoint

This source checkpoint starts from the product-finalization candidate. It includes
13 reviewed H1-B.0 paths: the transactional dedicated-account registrar and native
adapter, installer prerequisites/journal guards, canonical service stop path,
installation instructions, and integration regressions. No installer is run by
creating this checkpoint. The original candidate and main are unchanged.

## Validation and boundaries

`tests/h1_registration` contains the former isolated regression sources, with
repository-relative imports. Transaction, ACL policy, preflight and abrupt helper
termination tests use a fake SCM/CNG adapter and real disposable journals. They do
not validate native SCM, effective filesystem ACLs or private-key access. The C#
profile-path regression source is included, but native execution remains subject
to Application Control and must not be bypassed.

Run Python regressions with `python -B tests/run_offline.py`. Run JavaScript tests
with `node --test frontend/core.test.mjs` and build with
`node frontend/build.mjs`. Run the PowerShell sources with a new private `-Area`
outside the repository. For example:

```
pwsh -NoProfile -NonInteractive -File tests/h1_registration/transaction.tests.ps1 -Area NEW_PRIVATE_TEST_AREA
pwsh -NoProfile -NonInteractive -File tests/h1_registration/acl.tests.ps1 -Area ANOTHER_PRIVATE_TEST_AREA
pwsh -NoProfile -NonInteractive -File tests/h1_registration/preflight.tests.ps1 -Area THIRD_PRIVATE_TEST_AREA
python -B tests/h1_registration/process_recovery.py --area NEW_PRIVATE_RECOVERY_AREA --powershell APPROVED_PWSH_PATH
```

These placeholders require reviewed local paths. PowerShell policy and transaction tests run in
Windows PowerShell 5.1 x64 and PowerShell 7 in the synthetic development harness;
the native adapter requires Windows
PowerShell 5.1 x64 and .NET Framework >=4.6. It is not invoked by those tests.

## Offline startup inspection

`lab/offline` adds bounded, read-only metadata readers for already verified
disposable images. See its README for preconditions, command contracts, writer
exclusion, permitted registry namespaces and limitations. No VM or installed
executable is started; no filesystem is mounted or repaired. The tools are not
part of the installed agent and must not receive production credentials.

A differencing VDI is equivalent only when the complete map contains exclusively
FREE/inherit entries and parent UUID/modification UUID and sizes match. Zero-block
entries disprove equivalence even if the allocated counter is zero.

Case-insensitive matching includes commands and wrapper metadata, not merely
service names. Legitimate Windows COM class namespaces can exceed 4096 children;
the metadata-only limit is 16384 with a bounded cell size. Value permissions and
4096-byte value bounds remain unchanged. Dirty hives fail closed without replay.

The offline lab inspection identified a legacy Ubuntu unit and inherited Windows
autologon. No neutralization is applied here. A normal boot remains blocked until
specific reversible measures on new working copies, remaining coverage gaps and
explicit boot authorization have been reviewed. Absence of a name match does not
prove absence of arbitrary startup code. Private images, hives, identifiers and
inspection evidence are deliberately outside Git.

## Operational gates still open

- Native dedicated-account SCM registration, CNG access and service recovery.
- Effective account ACLs and QueueSecurity on the authorized Windows clone.
- Targeted legacy-autostart neutralization and rollback, before any normal boot.
- Approved laboratory CA, mTLS binding and external/test OIDC configuration.
- Real, read-only collection on the specifically authorized lab endpoint.

The Win32 retry remains limited to confirmed sharing/lock conflicts 32/33 during
opening. The original C0.4 occurrence remains **NOT PROVEN**. This checkpoint is
not commercial homologation and does not authorize H1-B.2, installation or collection.
