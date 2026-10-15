"""Proposal: static lock admission, not an authorization authority."""
from pathlib import Path
import hashlib, json, platform, re, sys
PROFILES={**{f"windows-py3{x}":("Windows",f"3.{x}") for x in range(10,15)},"linux-py312":("Linux","3.12")}
def strict_mapping(pairs):
    result={}
    for key,value in pairs:
        if key in result:raise ValueError("Duplicate attestation key")
        result[key]=value
    return result

def validate(root,profile,system,version):
    if profile not in PROFILES or PROFILES[profile]!=(system,version):raise ValueError("Platform/profile mismatch")
    lock=root/"requirements"/(profile+".lock.txt")
    approval=root/"requirements"/(profile+".attestation.json")
    raw=lock.read_bytes(); att=json.loads(approval.read_text(encoding="utf-8"),object_pairs_hook=strict_mapping)
    if att.get("profile")!=profile or att.get("approved") is not True or att.get("validated_clean_checkout") is not True:raise ValueError("Review missing")
    if att.get("lock_sha256")!=hashlib.sha256(raw).hexdigest():raise ValueError("Lock digest mismatch")
    names=set()
    for line in raw.decode("utf-8").splitlines():
        line=line.strip()
        if not line or line.startswith("#"):continue
        m=re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)(?: --hash=sha256:[0-9a-f]{64})+",line)
        if not m:raise ValueError("Only exact hashed single-line requirements allowed")
        name=re.sub(r"[-_.]+","-",m[1]).lower()
        if name in names:raise ValueError("Duplicate package")
        names.add(name)
    if not names:raise ValueError("Empty lock")
    return len(names)
if __name__=="__main__":
    count=validate(Path.cwd(),sys.argv[1],platform.system(),".".join(map(str,sys.version_info[:2])))
    print(f"Lock structure admitted: {count} packages; artifact availability and review provenance remain separate gates")
