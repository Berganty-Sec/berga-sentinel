# H1-B.1.2 offline preparation

The controlled lab inspection continues with installed operating systems off and
reference disks disconnected. Technical evidence is retained privately outside Git.
No original VM, identity, certificate, service or firewall is changed by this work.

The optional `lab/offline/inspect_startup.py --ext4-dirents` mode improves alias
inspection without mounting ext4. It binds displayed archive entries to actual
POSIX names by independent inode metadata and checks raw symlink targets. Literal
backslashes stay filename characters, never host separators. See the offline README
for gates, namespace limits and supported input constraints.

Synthetic regressions cover regular/aliased units, private targets, traversal,
cycles, ambiguous inode bindings, corrupt directories, encrypted/casefold features,
size/extent limits, wrong CLI kind and writer exclusion. The same read path must be
validated with synthetic data before any real disposable copy is inspected.

Offline metadata cannot prove native SCM/CNG operation, resolve every COM activation
mechanism, authenticate an installed binary or establish recovery after a real OS
restart. Normal boot and service installation are separate approval gates. Do not
disable Windows security/servicing tasks or unrelated systemd units to obtain a
positive result. Targeted masks and Winlogon changes require fresh working copies,
protected backups, a trusted editing tool, validation and an explicit rollback plan.

Source, installed-wheel and synthetic service tests are laboratory evidence, not
operational or commercial homologation. Win32 identity retry remains limited to
confirmed 32/33 opening conflicts; the original C0.4 cause remains NOT PROVEN.
