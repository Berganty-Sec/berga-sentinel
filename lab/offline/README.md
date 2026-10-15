# Offline H1 startup metadata inspection

Administrative laboratory tool, not an agent collector or mounted filesystem.
No VM initialization, disk attachment, services, installed programs, journal
replay, repairs, credentials or private keys. Use only authorized disposable RAW
copies, exact expected SHA-256 and an existing reviewed 7-Zip tool. No downloads.

The Windows-only ReadGuard uses GENERIC_READ + FILE_SHARE_READ on a fixed local
regular file; writers are denied for its lifetime. Prove this mechanism first on
a synthetic file (write allowed before/after, sharing violation32 during). Do not
substitute a writable file descriptor or claim POSIX share exclusion. 7-Zip only
lists selected entries and sends selected file bytes to memory through `e -so`;
no archive paths are extracted onto the host. Path traversal/ADS/absolute paths,
output sizes and command duration are bounded. No raw arguments are persisted.

Before inspecting real copies: validate the synthetic chain and fixture hash,
validate the RAW reference hash, check NTFS/ext4 volume status, block hibernation
and recovery-required states. Keep copies, source disks and VMs unchanged.

```
python -B lab/offline/inspect_startup.py --tool PATH_TO_REVIEWED_7Z --image DISPOSABLE_RAW --kind NTFS --expected-sha256 APPROVED_HASH --out NEW_PRIVATE_OUTPUT
python -B lab/offline/inspect_startup.py --tool PATH_TO_REVIEWED_7Z --image DISPOSABLE_RAW --kind Ext --expected-sha256 APPROVED_HASH --out NEW_PRIVATE_OUTPUT
```

Do not run placeholders. Outputs must be outside the repository in a private
directory. MATCHED_IDENTIFIERS_PRIVATE.json contains exact identifiers for future
manual review; never commit evidence, private images, hive data, commands or
credentials. SUMMARY contains counts, redacted findings, gaps and before/after
hashes. Any gap remains a gap, never a safe result. A read failure is not absence.

Coverage: all enumerated Windows ControlSets/service command and ServiceDll fields,
machine/user Run/RunOnce, Winlogon metadata (never DefaultPassword), scheduled task
Exec/COM metadata, Startup/GroupPolicy files and explicitly referenced wrappers.
Linux unit contents, aliases/templates/drop-ins, user units/linger, cron/init/rc,
desktop autostart and referenced scripts. Container restart metadata presence is
a separate-review gap; no environment secrets are extracted. Matching is casefold
based and considers commands/paths, not just a service/unit's name.

The REGF reader rejects dirty hives and denies SAM credential values and private
namespaces. Ext4 direct inode extent reads are bounded and the first16 are compared
to the independent archive reader. Unknown features fail closed. These tools do
not attest the whole OS, authenticate arbitrary binaries, decode every dynamic
script, or prove absence of all possible programs. Gaps and hits require review.

VDI equivalence helper only proves inheritance when every map entry is FREE,
allocated=0, disk sizes and parent UUID/modification UUID match. ZERO map entries
are changes even with allocated=0. Tests include both counterexamples. Never infer
equivalence from a small VDI or its container SHA alone.

No finding authorizes neutralization. Prepare exact per-entry, reversible steps
on a new working copy; preserve original chains, identifiers and checkpoints.
First boot, installation, native SCM/CNG and collection need separate approval.

The `source_sha256` finding field hashes its observation string (which can combine
a name and public fields), not necessarily raw file bytes. Input image hashes are
separate. Before a future edit, capture the exact target file/hive hash and its
public before/after values; never use an observation digest as a file checksum.

On Windows, archive spelling of ext4 literal-backslash names is not assumed
to be reversible. Such alias targets fail with `ext4_escaped_alias_unresolved`;
they are coverage gaps, not proof of a missing target. No guessed mappings or
filesystem writes are used to resolve them.

Coverage also includes WOW6432Node machine Run/RunOnce and explicit shell login
profiles. Dynamic scripts, opaque shortcuts, IFEO/AppInit injection, binary
contents and application-specific restart plugins are not comprehensively
attested; absence of text matches never authorizes boot by itself.
