using System;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace Berga.H1 {
 public sealed class ServiceInfo {public bool Exists;public string Binary;public string Account;public int Start;public bool Stopped;}
 public sealed class AccountProof {public string Name;public string Sid;public bool NonAdministrator;public bool CngPossession;public DateTime NotBefore,NotAfter;}
 public static class NativeService {
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Config {public uint Type,Start,Error;public IntPtr Binary,Group;public uint Tag;public IntPtr Dependencies,Account,Display;}
  [StructLayout(LayoutKind.Sequential)] struct Status {public uint Type,Current,Accepted,WinExit,SpecificExit,Checkpoint,WaitHint;}
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Profile {public int Size,Flags;public string User,Path,Default,Server,Policy;public IntPtr Handle;}
  [StructLayout(LayoutKind.Sequential)] struct CertContext {public uint Encoding;public IntPtr Encoded;public uint Length;public IntPtr Info,Store;}
  [StructLayout(LayoutKind.Sequential)] struct Blob {public uint Length;public IntPtr Data;}
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] struct Padding {public string Algorithm;}
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenSCManager(string machine,string db,uint access);
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr OpenService(IntPtr scm,string name,uint access);
  [DllImport("advapi32",SetLastError=true)] static extern bool CloseServiceHandle(IntPtr h);
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryServiceConfig(IntPtr h,IntPtr data,uint size,out uint need);
  [DllImport("advapi32",SetLastError=true)] static extern bool QueryServiceStatus(IntPtr h,out Status status);
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateService(IntPtr scm,string name,string display,uint access,uint type,uint start,uint error,string binary,string group,IntPtr tag,string dep,string account,IntPtr password);
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ChangeServiceConfig(IntPtr svc,uint type,uint start,uint error,string binary,string group,IntPtr tag,string dep,string account,IntPtr password,string display);
  [DllImport("advapi32",SetLastError=true)] static extern bool DeleteService(IntPtr svc);
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LogonUser(string name,string domain,IntPtr password,int type,int provider,out IntPtr token);
  [DllImport("userenv",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LoadUserProfile(IntPtr token,ref Profile info);
  [DllImport("userenv",SetLastError=true)] static extern bool UnloadUserProfile(IntPtr token,IntPtr profile);
  [DllImport("kernel32",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
  [DllImport("crypt32",SetLastError=true)] static extern IntPtr CertOpenCurrentUserStore(uint flags);
  [DllImport("crypt32",SetLastError=true)] static extern IntPtr CertFindCertificateInStore(IntPtr store,uint encoding,uint flags,uint find,ref Blob blob,IntPtr previous);
  [DllImport("crypt32",SetLastError=true)] static extern bool CertCloseStore(IntPtr store,uint flags);
  [DllImport("crypt32",SetLastError=true)] static extern bool CertFreeCertificateContext(IntPtr cert);
  [DllImport("crypt32",SetLastError=true)] static extern bool CryptAcquireCertificatePrivateKey(IntPtr cert,uint flags,IntPtr reserved,out IntPtr key,out uint spec,out bool free);
  [DllImport("ncrypt",CharSet=CharSet.Unicode)] static extern int NCryptGetProperty(IntPtr key,string prop,out uint value,uint size,out uint actual,uint flags);
  [DllImport("ncrypt")] static extern int NCryptFreeObject(IntPtr key);
  [DllImport("ncrypt")] static extern int NCryptSignHash(IntPtr key,ref Padding padding,byte[] hash,int hashLength,byte[] signature,int signatureLength,out int actual,uint flags);
  static void Require(bool ok) {if(!ok)throw new InvalidOperationException("native_operation_failed_"+Marshal.GetLastWin32Error());}
  static IntPtr Manager(){var h=OpenSCManager(null,null,3);Require(h!=IntPtr.Zero);return h;}
  public static ServiceInfo Inspect(string name) {
   IntPtr mgr=IntPtr.Zero,svc=IntPtr.Zero,buf=IntPtr.Zero;
   try {
    mgr=Manager();svc=OpenService(mgr,name,5);
    if(svc==IntPtr.Zero){if(Marshal.GetLastWin32Error()==1060)return new ServiceInfo{Exists=false};Require(false);}
    uint needed;QueryServiceConfig(svc,IntPtr.Zero,0,out needed);
    Require(needed>0&&needed<=65536);buf=Marshal.AllocHGlobal((int)needed);Require(QueryServiceConfig(svc,buf,needed,out needed));
    var c=(Config)Marshal.PtrToStructure(buf,typeof(Config));Status st;Require(QueryServiceStatus(svc,out st));
    return new ServiceInfo{Exists=true,Binary=Marshal.PtrToStringUni(c.Binary),Account=Marshal.PtrToStringUni(c.Account),Start=(int)c.Start,Stopped=st.Current==1};
   } finally {if(buf!=IntPtr.Zero)Marshal.FreeHGlobal(buf);if(svc!=IntPtr.Zero)CloseServiceHandle(svc);if(mgr!=IntPtr.Zero)CloseServiceHandle(mgr);}
  }
  public static void Create(string name,string binary,string account,SecureString password) {
   IntPtr mgr=IntPtr.Zero,svc=IntPtr.Zero,p=IntPtr.Zero;
   try {mgr=Manager();p=Marshal.SecureStringToGlobalAllocUnicode(password);svc=CreateService(mgr,name,name,5,16,3,1,binary,null,IntPtr.Zero,null,account,p);Require(svc!=IntPtr.Zero);}
   finally {if(p!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(p);if(svc!=IntPtr.Zero)CloseServiceHandle(svc);if(mgr!=IntPtr.Zero)CloseServiceHandle(mgr);}
  }
  public static void Configure(string name,string binary,int start) {
   IntPtr mgr=IntPtr.Zero,svc=IntPtr.Zero;
   try {mgr=Manager();svc=OpenService(mgr,name,2);Require(svc!=IntPtr.Zero);
    // Null account/password: NEVER rotate existing credentials; rollback needs no password.
    Require(ChangeServiceConfig(svc,0xffffffff,(uint)start,0xffffffff,binary,null,IntPtr.Zero,null,null,IntPtr.Zero,null));
   } finally {if(svc!=IntPtr.Zero)CloseServiceHandle(svc);if(mgr!=IntPtr.Zero)CloseServiceHandle(mgr);}
  }
  public static void RemoveCreated(string name) {
   IntPtr mgr=IntPtr.Zero,svc=IntPtr.Zero;
   try {mgr=Manager();svc=OpenService(mgr,name,0x10000);Require(svc!=IntPtr.Zero);Require(DeleteService(svc));}
   finally {if(svc!=IntPtr.Zero)CloseServiceHandle(svc);if(mgr!=IntPtr.Zero)CloseServiceHandle(mgr);}
  }
  internal static string ProfileRegistryPath(string sid) {
   if(!System.Text.RegularExpressions.Regex.IsMatch(sid ?? "", @"\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z"))throw new ArgumentException("profile_sid_invalid");
   return @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\"+sid;
  }
  public static AccountProof Prove(string account,SecureString password,string thumbprint) {
   // No network. Future explicit VM authorization required; never invoked by offline tests.
   var parts=account.Split('\\');
   if(parts.Length!=2||!String.Equals(parts[0],Environment.MachineName,StringComparison.OrdinalIgnoreCase)||password==null||password.Length==0)throw new InvalidOperationException("dedicated_local_account_required");
   IntPtr p=IntPtr.Zero,token=IntPtr.Zero;Profile profile=new Profile();bool loaded=false;
   try {
    p=Marshal.SecureStringToGlobalAllocUnicode(password);
    // SERVICE logon validates allow/deny rights including effective group policy.
    Require(LogonUser(parts[1],parts[0],p,5,0,out token));
    Marshal.ZeroFreeGlobalAllocUnicode(p);p=IntPtr.Zero;
    using(var id=new WindowsIdentity(token)) {
     var principal=new WindowsPrincipal(id);string sid=id.User.Value;
     if(principal.IsInRole(WindowsBuiltInRole.Administrator)||!sid.StartsWith("S-1-5-21-")||sid.EndsWith("-500")||sid.EndsWith("-501"))throw new InvalidOperationException("privileged_account_rejected");
     using(var existingProfile=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(ProfileRegistryPath(sid))) {
      if(existingProfile==null||existingProfile.GetValue("ProfileImagePath")==null)throw new InvalidOperationException("existing_profile_required");
     }
     profile.Size=Marshal.SizeOf(typeof(Profile));profile.Flags=1;profile.User=parts[1];Require(LoadUserProfile(token,ref profile));loaded=true;
     DateTime[] dates;using(var impersonation=id.Impersonate()){dates=ProveCertificate(thumbprint);}
     return new AccountProof{Name=id.Name,Sid=sid,NonAdministrator=true,CngPossession=true,NotBefore=dates[0],NotAfter=dates[1]};
    }
   } finally {
    if(p!=IntPtr.Zero)Marshal.ZeroFreeGlobalAllocUnicode(p);
    bool profileClosed=!loaded||UnloadUserProfile(token,profile.Handle);
    if(token!=IntPtr.Zero)CloseHandle(token);
    if(!profileClosed)throw new InvalidOperationException("profile_unload_failed");
   }
  }
  static DateTime[] ProveCertificate(string thumbprint) {
   if(!System.Text.RegularExpressions.Regex.IsMatch(thumbprint,"\\A[0-9a-fA-F]{40}\\z"))throw new InvalidOperationException("invalid_thumbprint");
   byte[] lookup=new byte[20];for(int i=0;i<20;i++)lookup[i]=Convert.ToByte(thumbprint.Substring(i*2,2),16);
   IntPtr store=IntPtr.Zero,cert=IntPtr.Zero,key=IntPtr.Zero,data=IntPtr.Zero;bool free=false;
   try {
    store=CertOpenCurrentUserStore(0x4000|0x8000);Require(store!=IntPtr.Zero);
    data=Marshal.AllocHGlobal(20);Marshal.Copy(lookup,0,data,20);var blob=new Blob{Length=20,Data=data};
    cert=CertFindCertificateInStore(store,0x10001,0,0x10000,ref blob,IntPtr.Zero);Require(cert!=IntPtr.Zero);
    var ctx=(CertContext)Marshal.PtrToStructure(cert,typeof(CertContext));byte[] der=new byte[ctx.Length];Marshal.Copy(ctx.Encoded,der,0,der.Length);
    using(var publicCert=new X509Certificate2(der)) {
     DateTime now=DateTime.UtcNow;if(now<publicCert.NotBefore.ToUniversalTime()||now>=publicCert.NotAfter.ToUniversalTime())throw new InvalidOperationException("certificate_lifetime");
     bool client=false;
     foreach(X509Extension ext in publicCert.Extensions) {
      if(ext.Oid.Value=="2.5.29.37")foreach(Oid oid in new X509EnhancedKeyUsageExtension(ext,ext.Critical).EnhancedKeyUsages)if(oid.Value=="1.3.6.1.5.5.7.3.2")client=true;
      if(ext.Oid.Value=="2.5.29.19"&&new X509BasicConstraintsExtension(ext,ext.Critical).CertificateAuthority)throw new InvalidOperationException("ca_certificate_rejected");
     }
     if(!client)throw new InvalidOperationException("client_auth_required");
     uint spec;Require(CryptAcquireCertificatePrivateKey(cert,0x40044,IntPtr.Zero,out key,out spec,out free));
     if(spec!=0xffffffff)throw new InvalidOperationException("cng_required");uint policy,actual;
     if(NCryptGetProperty(key,"Export Policy",out policy,4,out actual,0)!=0||actual!=4||policy!=0)throw new InvalidOperationException("nonexportable_required");
     byte[] challenge=Guid.NewGuid().ToByteArray(),hash;using(var sha=SHA256.Create())hash=sha.ComputeHash(challenge);
     var padding=new Padding{Algorithm="SHA256"};int count;
     if(NCryptSignHash(key,ref padding,hash,hash.Length,null,0,out count,0x40|2)!=0||count<256||count>512)throw new InvalidOperationException("cng_signature_failed");
     byte[] signature=new byte[count];if(NCryptSignHash(key,ref padding,hash,hash.Length,signature,signature.Length,out count,0x40|2)!=0)throw new InvalidOperationException("cng_signature_failed");
     using(var rsa=(RSA)publicCert.PublicKey.Key)if(!rsa.VerifyHash(hash,signature,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1))throw new InvalidOperationException("cng_possession_failed");
     return new[]{publicCert.NotBefore.ToUniversalTime(),publicCert.NotAfter.ToUniversalTime()};
    }
   } finally {if(free&&key!=IntPtr.Zero)NCryptFreeObject(key);if(cert!=IntPtr.Zero)CertFreeCertificateContext(cert);if(store!=IntPtr.Zero)CertCloseStore(store,0);if(data!=IntPtr.Zero)Marshal.FreeHGlobal(data);}
  }
 }
 public static class FileGuard {
  [StructLayout(LayoutKind.Sequential)] struct FileInfo {public uint Attributes;public System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;}
  [DllImport("kernel32",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFile(string path,uint access,uint share,IntPtr sa,uint creation,uint flags,IntPtr template);
  [DllImport("kernel32",SetLastError=true)] static extern bool GetFileInformationByHandle(IntPtr h,out FileInfo info);
  [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
  static FileInfo Info(string path) {
   IntPtr h=CreateFile(path,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
   if(h==new IntPtr(-1))throw new InvalidOperationException("file_handle_failed");
   try {FileInfo i;if(!GetFileInformationByHandle(h,out i)||(i.Attributes&0x400)!=0)throw new InvalidOperationException("file_identity_failed");return i;}
   finally {CloseHandle(h);}
  }

  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(string text,uint rev,out IntPtr sd,out uint size);
  [DllImport("advapi32")] static extern bool GetSecurityDescriptorOwner(IntPtr sd,out IntPtr owner,out bool def);
  [DllImport("advapi32")] static extern bool GetSecurityDescriptorGroup(IntPtr sd,out IntPtr group,out bool def);
  [DllImport("advapi32")] static extern bool GetSecurityDescriptorDacl(IntPtr sd,out bool present,out IntPtr dacl,out bool def);
  [DllImport("advapi32")] static extern bool GetSecurityDescriptorControl(IntPtr sd,out ushort control,out uint revision);
  [DllImport("advapi32")] static extern uint SetSecurityInfo(IntPtr h,uint type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
  [DllImport("kernel32")] static extern IntPtr LocalFree(IntPtr p);
  public static void SetPinnedAcl(string path,string expected,string sddl) {
   IntPtr h=CreateFile(path,0xe0080,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero),sd=IntPtr.Zero;
   if(h==new IntPtr(-1))throw new InvalidOperationException("acl_handle_failed");
   try {
    FileInfo i;if(!GetFileInformationByHandle(h,out i)||(i.Attributes&0x400)!=0||((i.Attributes&0x10)==0&&i.Links!=1)||i.Volume+":"+i.IndexHigh+":"+i.IndexLow!=expected)throw new InvalidOperationException("acl_identity_changed");
    uint length;if(!ConvertStringSecurityDescriptorToSecurityDescriptor(sddl,1,out sd,out length))throw new InvalidOperationException("acl_descriptor_failed");
    IntPtr owner,group,dacl;bool def,present;ushort control;uint revision;
    if(!GetSecurityDescriptorOwner(sd,out owner,out def)||!GetSecurityDescriptorGroup(sd,out group,out def)||!GetSecurityDescriptorDacl(sd,out present,out dacl,out def)||!present||dacl==IntPtr.Zero||!GetSecurityDescriptorControl(sd,out control,out revision))throw new InvalidOperationException("acl_descriptor_failed");
    uint flags=4|((control&0x1000)!=0?0x80000000u:0x20000000u);if(owner!=IntPtr.Zero)flags|=1;if(group!=IntPtr.Zero)flags|=2;
    if(SetSecurityInfo(h,1,flags,owner,group,dacl,IntPtr.Zero)!=0)throw new InvalidOperationException("acl_apply_failed");
   } finally {if(sd!=IntPtr.Zero)LocalFree(sd);CloseHandle(h);}
  }

  public static int LinkCount(string path){return (int)Info(path).Links;}
  public static string Stamp(string path){var i=Info(path);return i.Volume+":"+i.IndexHigh+":"+i.IndexLow;}
 }

 public sealed class PrivilegeScope:IDisposable {
  [StructLayout(LayoutKind.Sequential)] struct Luid {public uint Low;public int High;}
  [StructLayout(LayoutKind.Sequential)] struct Privileges {public uint Count;public Luid Id;public uint Attributes;}
  [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
  [DllImport("advapi32",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint rights,out IntPtr token);
  [DllImport("advapi32",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool LookupPrivilegeValue(string system,string name,out Luid value);
  [DllImport("advapi32",SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr token,bool disable,ref Privileges next,uint size,out Privileges previous,out uint actual);
  IntPtr token;readonly System.Collections.Generic.List<Privileges> old=new System.Collections.Generic.List<Privileges>();
  public PrivilegeScope() {
   try {
    if(!OpenProcessToken(GetCurrentProcess(),0x28,out token))throw new InvalidOperationException("executor_privilege_unavailable");
    foreach(string name in new[]{"SeBackupPrivilege","SeRestorePrivilege"}) {
     Luid id;if(!LookupPrivilegeValue(null,name,out id))throw new InvalidOperationException("executor_privilege_unavailable");
     var next=new Privileges{Count=1,Id=id,Attributes=2};Privileges previous;uint actual;
     bool ok=AdjustTokenPrivileges(token,false,ref next,(uint)Marshal.SizeOf(typeof(Privileges)),out previous,out actual);
     int error=Marshal.GetLastWin32Error();if(ok)old.Add(previous);
     if(!ok||error!=0)throw new InvalidOperationException("executor_privilege_unavailable");
    }
   } catch {Dispose();throw;}
  }
  public void Dispose() {
   if(token==IntPtr.Zero)return;bool failed=false;
   for(int i=old.Count-1;i>=0;i--){var restore=old[i];Privileges ignored;uint actual;if(!AdjustTokenPrivileges(token,false,ref restore,(uint)Marshal.SizeOf(typeof(Privileges)),out ignored,out actual))failed=true;}
   CloseHandle(token);token=IntPtr.Zero;old.Clear();if(failed)throw new InvalidOperationException("executor_privilege_restore_failed");
  }
 }

 public sealed class LockSet:IDisposable {
  PrivilegeScope privileges;
  readonly System.Collections.Generic.List<System.IO.FileStream> files=new System.Collections.Generic.List<System.IO.FileStream>();
  public LockSet(string registration,string[] runtime) {
   try {
    privileges=new PrivilegeScope();
    files.Add(new System.IO.FileStream(registration,System.IO.FileMode.OpenOrCreate,System.IO.FileAccess.ReadWrite,System.IO.FileShare.None));
    foreach(string path in runtime) {
     if(FileGuard.LinkCount(path)!=1)throw new InvalidOperationException("unsafe_runtime_lock");
     var file=new System.IO.FileStream(path,System.IO.FileMode.Open,System.IO.FileAccess.ReadWrite,System.IO.FileShare.ReadWrite);
     files.Add(file);file.Lock(0,1);
    }
   } catch {Dispose();throw;}
  }
  public void Dispose(){try{for(int i=files.Count-1;i>=0;i--)files[i].Dispose();files.Clear();}finally{if(privileges!=null){privileges.Dispose();privileges=null;}}}
 }

}
