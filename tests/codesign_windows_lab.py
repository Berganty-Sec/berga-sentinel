"""Windows code-signing lab: private Sentinel signing CA, Authenticode, pinned and trusted verification.

Run on a disposable Windows machine with administrator rights (CI runner). It creates two throwaway
signing CAs, signs a compiled EXE, a DLL and a PowerShell script, and proves:
unsigned, tampered and foreign-CA files are rejected; trust is added only to LocalMachine Root and
TrustedPublisher for the lab root and removed again afterwards; AllSigned runs only the signed script.
"""
import argparse,hashlib,importlib.util,json,os,secrets,shutil,subprocess,sys,tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/'packaging/CodeSigning.ps1'
PS=str(Path(os.environ.get('SystemRoot',r'C:\Windows'))/'System32/WindowsPowerShell/v1.0/powershell.exe')
CSC=Path(os.environ.get('SystemRoot',r'C:\Windows'))/'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
checks=[]
ENV={k:v for k,v in os.environ.items() if k.upper()!='PSMODULEPATH'}  # 5.1 must not load PowerShell 7 modules

def ps(*args,expect=0):
    result=subprocess.run([PS,'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(SCRIPT),*args],capture_output=True,text=True,env=ENV)
    if result.returncode!=expect:
        raise AssertionError('CodeSigning.ps1 %s returned %s, expected %s\n%s\n%s'%(args[:2],result.returncode,expect,result.stdout,result.stderr))
    return result.stdout
def verdicts(text):
    data=json.loads(text);return data if isinstance(data,list) else [data]
def check(name,condition,detail=''):
    if not condition:raise AssertionError(name+' failed '+str(detail))
    checks.append(name)
def authority(work,name):
    rootpw=work/(name+'-root.pw');signpw=work/(name+'-sign.pw')
    rootpw.write_text(secrets.token_urlsafe(32),encoding='ascii');signpw.write_text(secrets.token_urlsafe(32),encoding='ascii')
    out=work/name;info=json.loads(ps('-Action','NewAuthority','-OutDir',str(out),'-RootPasswordFile',str(rootpw),'-SigningPasswordFile',str(signpw)))
    return {'dir':out,'info':info,'signpw':signpw,'root':out/'sentinel-codesign-root.cer','publisher':out/'sentinel-codesign-publisher.cer','pfx':out/'sentinel-codesign.pfx'}
def store_has(thumb):
    out=subprocess.run([PS,'-NoProfile','-NonInteractive','-Command',
        "@('Root','TrustedPublisher','My')|%%{Test-Path ('Cert:\\LocalMachine\\'+$_+'\\%s')};Test-Path 'Cert:\\CurrentUser\\My\\%s'"%(thumb,thumb)],
        capture_output=True,text=True,check=True,env=ENV).stdout.split()
    return [x=='True' for x in out]

ROOT_LIMITS=r'''
param($Cer,$Pfx,$PwFile)
$ErrorActionPreference='Stop'
$c=New-Object Security.Cryptography.X509Certificates.X509Certificate2 $Cer
$eku=@($c.Extensions|Where-Object{$_.Oid.Value -eq '2.5.29.37'}|ForEach-Object{$_.EnhancedKeyUsages}|ForEach-Object{$_.Value})
$pw=ConvertTo-SecureString -String ([IO.File]::ReadAllText($PwFile)).Trim() -AsPlainText -Force
$r=Import-PfxCertificate -FilePath $Pfx -CertStoreLocation 'Cert:\CurrentUser\My' -Password $pw
$leaf=$null
try {
 # What a thief holding the root key would try: a TLS server certificate for an unrelated site.
 $leaf=New-SelfSignedCertificate -Type SSLServerAuthentication -DnsName 'bank.example.test' -Signer $r -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048
 $chain=New-Object Security.Cryptography.X509Certificates.X509Chain
 $chain.ChainPolicy.RevocationMode='NoCheck'
 [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid '1.3.6.1.5.5.7.3.1'))
 $built=$chain.Build($leaf)
 $status=@($chain.ChainStatus|ForEach-Object{[string]$_.Status})
 [pscustomobject]@{eku=$eku;tls_chain_valid=$built;status=$status}|ConvertTo-Json -Compress
} finally {
 foreach($x in @($leaf,$r)){if($x){Remove-Item -LiteralPath ('Cert:\CurrentUser\My\'+$x.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue}}
}
'''
def root_limits(work,auth):
    script=work/'root-limits.ps1';script.write_text(ROOT_LIMITS,encoding='ascii')
    out=subprocess.run([PS,'-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',str(script),
        '-Cer',str(auth['root']),'-Pfx',str(auth['dir']/'sentinel-codesign-root.OFFLINE.pfx'),'-PwFile',str(work/'ours-root.pw')],
        capture_output=True,text=True,env=ENV)
    if out.returncode!=0:raise AssertionError('root limits probe failed\n'+out.stdout+out.stderr)
    return json.loads(out.stdout.strip().splitlines()[-1])

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--lab',action='store_true',required=True);p.parse_args()
    if os.name!='nt':raise SystemExit('Windows only')
    work=Path(tempfile.mkdtemp(prefix='sentinel-codesign-'))
    ours=authority(work,'ours');foreign=authority(work,'foreign')
    info=ours['info']
    check('authority_not_public',info['publicly_trusted'] is False)
    check('keys_not_left_in_store',store_has(info['root_thumbprint'])==[False]*4 and store_has(info['signing_thumbprint'])==[False]*4)
    check('only_public_certs_for_clients',ours['root'].is_file() and ours['publisher'].is_file())

    # Targets: a compiled EXE and DLL (like the installer and service host) and a PowerShell script.
    src=work/'app.cs';src.write_text('class P{static int Main(){System.Console.WriteLine("ok");return 0;}}',encoding='ascii')
    exe=work/'Sample.exe';dll=work/'Sample.dll';script=work/'Sample.ps1'
    subprocess.run([str(CSC),'/nologo','/target:exe','/platform:x64','/out:'+str(exe),str(src)],check=True,capture_output=True)
    subprocess.run([str(CSC),'/nologo','/target:library','/platform:x64','/out:'+str(dll),str(ROOT/'packaging/NativeService.cs')],check=True,capture_output=True)
    script.write_text("Write-Output 'signed-ok'\r\n",encoding='ascii')
    unsigned=work/'Unsigned.ps1';shutil.copyfile(script,unsigned)
    targets=[exe,dll,script]

    v=verdicts(ps('-Action','Verify','-RootCer',str(ours['root']),'-Path',str(exe),expect=3))
    check('unsigned_rejected',v[0]['ok'] is False and v[0]['reason']=='NotSigned',v)

    # Sign through the same function the distribution build uses.
    spec=importlib.util.spec_from_file_location('builddist',ROOT/'packaging/build-distributions.py');build=importlib.util.module_from_spec(spec);spec.loader.exec_module(build)
    opts=build.signing_options(argparse.Namespace(codesign_pfx=str(ours['pfx']),codesign_password_file=str(ours['signpw']),
        codesign_root_cer=str(ours['root']),codesign_publisher_cer=str(ours['publisher']),timestamp_url=None))
    build.codesign(ROOT,targets,opts)
    for f in targets:
        v=verdicts(ps('-Action','Verify','-RootCer',str(ours['root']),'-Path',str(f)))
        check('pinned_ok_'+f.suffix[1:],v[0]['ok'] and v[0]['signer']==info['signing_thumbprint'],v)
    v=verdicts(ps('-Action','Verify','-RequireTrusted','-RootCer',str(ours['root']),'-Path',str(exe),expect=3))
    check('not_trusted_before_admin_trust',v[0]['ok'] is False and v[0]['status']!='Valid',v)

    tampered_exe=work/'Tampered.exe';data=bytearray(exe.read_bytes());data[0x400]^=0xFF;tampered_exe.write_bytes(bytes(data))
    tampered_ps=work/'Tampered.ps1';tampered_ps.write_text(script.read_text(encoding='ascii').replace('signed-ok','changed!!'),encoding='ascii')
    for f in (tampered_exe,tampered_ps):
        v=verdicts(ps('-Action','Verify','-RootCer',str(ours['root']),'-Path',str(f),expect=3))
        check('tamper_rejected_'+f.suffix[1:],v[0]['ok'] is False and v[0]['status']=='HashMismatch',v)

    # A clean build signed by a different (foreign) signing CA.
    other=work/'Foreign.exe'
    subprocess.run([str(CSC),'/nologo','/target:exe','/platform:x64','/out:'+str(other),str(src)],check=True,capture_output=True)
    ps('-Action','Sign','-SigningPfx',str(foreign['pfx']),'-SigningPasswordFile',str(foreign['signpw']),'-RootCer',str(foreign['root']),'-Path',str(other))
    v=verdicts(ps('-Action','Verify','-RootCer',str(ours['root']),'-Path',str(other),expect=3))
    check('foreign_ca_rejected',v[0]['ok'] is False and v[0]['reason']=='SignerNotFromPinnedRoot',v)
    ps('-Action','Sign','-SigningPfx',str(foreign['pfx']),'-SigningPasswordFile',str(foreign['signpw']),'-RootCer',str(ours['root']),'-Path',str(other),expect=1)
    checks.append('sign_refuses_wrong_root')
    try:build.signing_options(argparse.Namespace(codesign_pfx=str(ours['pfx']),codesign_password_file=None,codesign_root_cer=None,codesign_publisher_cer=None,timestamp_url=None))
    except ValueError:checks.append('partial_signing_inputs_rejected')
    else:raise AssertionError('partial signing inputs accepted')

    sums=work/'SHA256SUMS.txt'
    sums.write_text(''.join(hashlib.sha256(f.read_bytes()).hexdigest()+'  '+f.name+'\n' for f in targets),encoding='ascii')
    ps('-Action','VerifySums','-Sums',str(sums));checks.append('sha256sums_ok')
    good=exe.read_bytes();exe.write_bytes(tampered_exe.read_bytes())
    ps('-Action','VerifySums','-Sums',str(sums),expect=3);exe.write_bytes(good);checks.append('sha256sums_tamper_rejected')

    # Admin trust on this machine only (what GPO/Intune does for a fleet), always removed afterwards.
    signtool=None
    kits=Path(os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)'))/'Windows Kits/10/bin'
    if kits.is_dir():
        found=sorted(kits.glob('10.*/x64/signtool.exe'))
        signtool=found[-1] if found else None
    try:
        ps('-Action','Trust','-RootCer',str(ours['root']),'-PublisherCer',str(ours['publisher']))
        check('trust_added',store_has(info['root_thumbprint'])[:2]==[True,False] and store_has(info['signing_thumbprint'])[:2]==[False,True])
        v=verdicts(ps('-Action','Verify','-RequireTrusted','-RootCer',str(ours['root']),'-Path',*[str(t) for t in targets[:1]]))
        check('trusted_valid_exe',v[0]['ok'] and v[0]['status']=='Valid',v)
        for f in targets[1:]:
            v=verdicts(ps('-Action','Verify','-RequireTrusted','-RootCer',str(ours['root']),'-Path',str(f)))
            check('trusted_valid_'+f.suffix[1:],v[0]['ok'] and v[0]['status']=='Valid',v)
        limits=root_limits(work,ours)
        eku=limits['eku'] if isinstance(limits['eku'],list) else [limits['eku']]
        check('root_eku_code_signing_only',eku==['1.3.6.1.5.5.7.3.3'],limits)
        check('trusted_root_cannot_vouch_for_tls',limits['tls_chain_valid'] is False and 'NotValidForUsage' in str(limits['status']),limits)
        v=verdicts(ps('-Action','Verify','-RequireTrusted','-RootCer',str(ours['root']),'-Path',str(tampered_exe),expect=3))
        check('trusted_tamper_still_rejected',v[0]['status']=='HashMismatch',v)
        if signtool:
            for f in (exe,dll):
                r=subprocess.run([str(signtool),'verify','/pa',str(f)],capture_output=True,text=True,env=ENV)
                check('signtool_verify_'+f.suffix[1:],r.returncode==0,r.stdout+r.stderr)
            r=subprocess.run([str(signtool),'verify','/pa',str(tampered_exe)],capture_output=True,text=True,env=ENV)
            check('signtool_rejects_tamper',r.returncode!=0,r.stdout)
            r=subprocess.run([str(signtool),'verify','/pa',str(other)],capture_output=True,text=True,env=ENV)
            check('signtool_rejects_untrusted_foreign',r.returncode!=0,r.stdout)
        r=subprocess.run([PS,'-NoProfile','-NonInteractive','-ExecutionPolicy','AllSigned','-File',str(script)],capture_output=True,text=True,env=ENV)
        check('allsigned_runs_signed_script',r.returncode==0 and r.stdout.strip()=='signed-ok',r.stdout+r.stderr)
        r=subprocess.run([PS,'-NoProfile','-NonInteractive','-ExecutionPolicy','AllSigned','-File',str(unsigned)],capture_output=True,text=True,env=ENV)
        check('allsigned_blocks_unsigned_script',r.returncode!=0 and 'signed-ok' not in r.stdout,r.stdout)
    finally:
        ps('-Action','Untrust','-RootCer',str(ours['root']),'-PublisherCer',str(ours['publisher']))
    check('trust_removed',store_has(info['root_thumbprint'])==[False]*4 and store_has(info['signing_thumbprint'])==[False]*4)
    shutil.rmtree(work,ignore_errors=True)
    report={'schema_version':'codesign-windows-lab.v1','checks':checks,'signtool':bool(signtool),'publicly_trusted':False}
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
