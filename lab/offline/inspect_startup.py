"""Read selected startup metadata from already verified disposable RAW copies.

No VM start, mounting, installed executable, repair, credential or private-key
access. Outputs redact commands and profile identifiers. Findings never authorize
changes: write a separate, reversible plan for the exact identified entry.
"""
import argparse,hashlib,io,json,re,time
from pathlib import Path
import xml.etree.ElementTree as ET
from readers import Archive,ReadGuard,check_volume,signals
from public_registry import PublicHive

class Audit:
    def __init__(self,archive):
        self.a=archive;self.counts={};self.findings=[];self.gaps=[];self.refs=[];self.private=[];self.private_gaps=[];self.started=time.monotonic()
    def count(self,key,n=1):self.counts[key]=self.counts.get(key,0)+n
    def gap(self,kind,identifier,exc):
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch('[A-Za-z0-9_]{1,80}',str(exc)) else type(exc).__name__
        self.gaps.append(kind+'_'+reason);self.private_gaps.append({'kind':kind,'identifier':identifier,'reason':reason})
    def finding(self,kind,identifier,content,extra=None):
        found=signals(content)
        if not found:return
        index=len(self.findings)+1
        self.findings.append({'id':index,'kind':kind,'signals':found,'source_sha256':hashlib.sha256(content.encode()).hexdigest(),'extra':extra or {},'action':'REVIEW_ONLY_NO_CHANGES_APPLIED'})
        # Exact metadata identifiers only; never command lines/arguments/secrets.
        self.private.append({'id':index,'kind':kind,'identifier':identifier})
    def text(self,entry):
        b=self.a.read(entry['Path'],1048576)
        if b.startswith((b'\xff\xfe',b'\xfe\xff')):return b.decode('utf-16')
        return b.decode('utf-8-sig',errors='strict')
    def wrap(self,value,kind):
        # Read only explicitly referenced script files; never execute or recursively
        # crawl arbitrary application/user trees. Environment/dynamic paths are gaps.
        if self.a.kind=='NTFS':
            refs=re.findall(r'(?i)(?:[a-z]:\\|%systemroot%\\|\\systemroot\\)[^"\r\n]*?\.(?:ps1|cmd|bat|vbs|js|py)(?=["\s]|$)',value)
            refs=[re.sub(r'(?i)^(?:[a-z]:|%systemroot%|\\systemroot)',lambda m:'' if m[0].endswith(':') else 'Windows',x).lstrip('\\').replace('\\','/') for x in refs]
        else:refs=re.findall(r'(?:^|[\s"\'])((?:/[^\s"\']+)+\.(?:sh|py|pl|rb))(?=[\s"\']|$)',value)
        for ref in set(refs):
            name=ref.lstrip('/')
            if name in self.refs:continue
            if len(self.refs)>512:self.gaps.append('wrapper_limit');return
            self.refs.append(name)
            try:
                if self.a.kind=='Ext':
                    name=self.a.resolve(name)
                    if name is None:raise ValueError('wrapper_target_masked')
                data=self.a.read(name,131072)
                if b'\0' in data[:256]:continue
                text=data.decode('utf-8-sig',errors='strict');self.count('referenced_wrappers_read')
                self.finding(kind+'_wrapper',name,text)
            except (ValueError,FileNotFoundError,UnicodeError) as exc:self.gap(kind+'_referenced_wrapper',name,exc)
        if re.search(r'(?i)-(?:enc|encodedcommand)\b',value):self.gaps.append(kind+'_encoded_command')
    def summary(self):return {'evidence_class':'offline metadata of disposable image, no guest execution','counts':self.counts,'findings':self.findings,'coverage_gaps':self.gaps,'seconds':round(time.monotonic()-self.started,2),'archive_calls':self.a.calls,'secrets_or_raw_commands_exported':False,'neutralization_applied':False}

def optional(h,path,name):
    try:return h.value(path,name)
    except KeyError:return None

def scan_run(a,h,prefix,tag):
    bases=(r'Microsoft\Windows\CurrentVersion\Run',r'Microsoft\Windows\CurrentVersion\RunOnce',r'Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    for root in bases:
        path=prefix+root
        try:names=h.public_value_names(path)
        except KeyError:continue
        for name in names:
            value=h.value(path,name)
            if not isinstance(value,str):raise ValueError('startup_command_not_string')
            a.count(tag+'_values');a.finding(tag,path+'\\'+name,value);a.wrap(value,tag)

def windows(archive):
    a=Audit(archive)
    archive.listing(['Windows/System32/config/SYSTEM','Windows/System32/config/SOFTWARE','hiberfil.sys'])
    if any(x.casefold()=='hiberfil.sys' for x in archive.cache):raise ValueError('hibernated_volume_blocked')
    system=PublicHive(io.BytesIO(archive.read('Windows/System32/config/SYSTEM',268435456)),'SYSTEM')
    software=PublicHive(io.BytesIO(archive.read('Windows/System32/config/SOFTWARE',268435456)),'SOFTWARE')
    try:
        selected={k:optional(system,'Select',k) for k in ('Current','Default','LastKnownGood')}
        a.counts['control_set_select']=selected
        sets=[x for x in system.public_names('') if re.fullmatch(r'ControlSet\d{3}',x,re.I)]
        a.counts['control_sets_scanned']=len(sets)
        for control in sets:
            for service in system.public_names(control+r'\Services'):
                path=control+'\\Services\\'+service
                fields={key:optional(system,path,key) for key in ('Start','Type','ImagePath','DisplayName','ObjectName','Group','DependOnService','DependOnGroup')}
                dll=optional(system,path+r'\Parameters','ServiceDll')
                text=service+' '+json.dumps(fields)+' '+str(dll or '')
                a.count('services_scanned');a.finding('service',path,text,{'start':fields['Start'],'type':fields['Type']})
                a.wrap(str(fields.get('ImagePath') or '')+' '+str(dll or ''),'service')
        scan_run(a,software,'','machine_Run')
        scan_run(a,software,'WOW6432Node\\','machine_WOW6432_Run')
        wl=r'Microsoft\Windows NT\CurrentVersion\Winlogon'
        auto=optional(software,wl,'AutoAdminLogon');a.counts['AutoAdminLogon']=auto
        for field in ('Shell','Userinit'):
            v=optional(software,wl,field)
            if v:a.count('winlogon_values');a.finding('winlogon',field,str(v));a.wrap(str(v),'winlogon')
        _,tasks=archive.listing(['Windows/System32/Tasks/*','Windows/System32/GroupPolicy/*','ProgramData/Microsoft/Windows/Start Menu/Programs/Startup/*','Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*'])
        for entry in tasks:
            if entry.get('Folder')=='+':continue
            name=entry['Path']
            try:
                data=archive.read(name,1048576)
                if '/Tasks/' in name:
                    xml=data.decode('utf-16') if data.startswith((b'\xff\xfe',b'\xfe\xff')) else data.decode('utf-8-sig')
                    if '<!DOCTYPE' in xml.upper() or '<!ENTITY' in xml.upper():raise ValueError('xml_dtd_forbidden')
                    root=ET.fromstring(xml);a.count('scheduled_tasks')
                    fragments=[];com=[]
                    for e in root.iter():
                        local=e.tag.rsplit('}',1)[-1]
                        if local in ('Command','Arguments','WorkingDirectory'):fragments.append(e.text or '')
                        if local=='ClassId':com.append((e.text or '').strip())
                    for clsid in com:
                        if not re.fullmatch(r'\{[0-9a-fA-F-]{36}\}',clsid):raise ValueError('invalid_task_clsid')
                        resolved=False
                        for base in ('Classes\\CLSID\\','WOW6432Node\\Classes\\CLSID\\'):
                            for suffix in ('\\InprocServer32','\\LocalServer32'):
                                v=optional(software,base+clsid+suffix,'')
                                if isinstance(v,str):fragments.append(v);resolved=True
                        a.count('task_COM_handlers')
                        if not resolved:a.gaps.append('task_COM_registration_unresolved')
                    text=' '.join(fragments);a.finding('scheduled_task',name,text);a.wrap(text,'scheduled_task')
                else:
                    a.count('startup_or_group_policy_files')
                    text=data.decode('utf-8',errors='ignore')+' '+data.decode('utf-16-le',errors='ignore')+' '+data[1:].decode('utf-16-le',errors='ignore')
                    a.finding('startup_or_group_policy',name,text);a.wrap(text,'startup')
            except (ValueError,ET.ParseError,UnicodeError) as exc:a.gap('task_or_startup',name,exc)
        _,profiles=archive.listing(['Users/*/NTUSER.DAT'])
        for index,entry in enumerate(profiles,1):
            if entry.get('Folder')=='+':continue
            a.count('user_hives_attempted')
            try:
                h=PublicHive(io.BytesIO(archive.read(entry['Path'],134217728)),'USER_STARTUP')
                try:
                    scan_run(a,h,'Software\\','user_Run')
                    for key in ('load','run'):
                        v=optional(h,r'Software\Microsoft\Windows NT\CurrentVersion\Windows',key)
                        if v:a.count('user_windows_startup');a.finding('user_windows_startup','profile-'+str(index),str(v));a.wrap(str(v),'user_windows_startup')
                    a.count('user_hives_scanned')
                finally:h.close()
            except ValueError as exc:a.gap('user_hive','profile-'+str(index),exc)
        return a
    finally:system.close();software.close()

def linux(archive):
    a=Audit(archive)
    patterns=['lib','bin','sbin','lib64','etc/systemd/system/*','etc/systemd/user/*','usr/lib/systemd/system/*','usr/lib/systemd/user/*','lib/systemd/system/*','home/*/.config/systemd/*','root/.config/systemd/*','var/lib/systemd/linger/*','etc/cron*','etc/cron*/*','var/spool/cron/*','etc/rc.local','etc/rc*.d/*','etc/init.d/*','etc/init/*','etc/supervisor*/*','etc/xdg/autostart/*','home/*/.config/autostart/*','root/.config/autostart/*','var/lib/docker/containers/*/hostconfig.json','etc/profile','etc/profile.d/*','etc/bash.bashrc','home/*/.profile','home/*/.bash_profile','home/*/.bash_login','home/*/.bashrc','root/.profile','root/.bash_profile','root/.bash_login','root/.bashrc']
    _,entries=archive.listing(patterns)
    for entry in entries:
        if entry.get('Folder')=='+':continue
        name=entry['Path'];kind='other_autostart'
        if 'systemd/' in name:kind='systemd'
        elif 'cron' in name:kind='cron'
        elif '/init.d/' in name or 'rc.local' in name:kind='init'
        elif 'autostart/' in name:kind='desktop_autostart'
        a.count(kind+'_entries')
        if name.startswith('var/lib/systemd/linger/'):
            a.count('linger_markers');continue
        link=entry.get('Symbolic Link','')
        if link:
            a.count('aliases_symlinks');a.finding(kind+'_alias',name,name+' '+link,{'masked':link=='/dev/null'})
            if kind=='systemd':
                try:
                    if getattr(archive,'metadata',None) is not None:
                        data=archive.read_unit_alias(name,1048576)
                    else:
                        target=archive.resolve(name)
                        if target and not re.search(r'\.(?:service|socket|path|timer|target|slice|mount|automount|scope|conf)$',target):raise ValueError('unit_alias_target_not_public_unit')
                        data=archive.read(target,1048576) if target else None
                    if data is not None:
                        content=data.decode('utf-8-sig',errors='strict');a.count('alias_targets_read');a.finding('systemd_alias_target',name,content);a.wrap(content,'systemd')
                except (ValueError,FileNotFoundError,UnicodeError,PermissionError) as exc:a.gap('systemd_alias_target',name,exc)
            continue
        if 'docker/containers/' in name:
            a.gaps.append('docker_restart_policy_requires_separate_review');continue
        try:
            text=a.text(entry)
            # Match only startup-relevant configuration text; never export it.
            a.finding(kind,name,name+' '+text);a.wrap(text,kind)
            a.count(kind+'_contents_scanned')
        except (ValueError,UnicodeError) as exc:a.gap(kind,name,exc)
    return a

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--tool',required=True,type=Path);p.add_argument('--image',required=True,type=Path);p.add_argument('--kind',choices=('NTFS','Ext'),required=True);p.add_argument('--expected-sha256',required=True);p.add_argument('--out',required=True,type=Path)
    p.add_argument('--ext4-dirents',action='store_true',help='Opt-in bounded ext4 directory metadata; no mount or writes')
    args=p.parse_args()
    if args.ext4_dirents and args.kind!='Ext':p.error('--ext4-dirents requires --kind Ext')
    args.out.mkdir(parents=True,exist_ok=False)
    hashes={n:hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest() for n in ('inspect_startup.py','readers.py','extents.py','public_registry.py','ext4_metadata.py')}
    (args.out/'SOURCE_HASHES.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
    with ReadGuard(args.image) as guard:
        before=guard.sha256()
        if before!=args.expected_sha256:raise ValueError('input_hash_mismatch')
        volume=check_volume(guard.file,args.kind)
        archive=Archive(args.tool,args.image,args.kind)
        if args.kind=='Ext':
            from extents import ExtReader
            archive.ext=ExtReader(guard.file,volume['offset'])
            if args.ext4_dirents:
                from ext4_metadata import MetadataNavigator
                archive.metadata=MetadataNavigator(guard.file,volume['offset'])
        audit=windows(archive) if args.kind=='NTFS' else linux(archive)
        after=guard.sha256()
        if before!=after:raise ValueError('input_hash_changed')
        summary=audit.summary();summary.update(volume=volume,input_sha256_before=before,input_sha256_after=after)
        summary.update(ext4_fast_reads=archive.fast_reads,ext4_independent_comparisons=archive.fast_compared,ext4_dirents=args.ext4_dirents,metadata_alias_reads=archive.metadata_alias_reads)
        (args.out/'SUMMARY.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
        # Exact matched identifiers are private evidence, never repository inputs.
        (args.out/'MATCHED_IDENTIFIERS_PRIVATE.json').write_text(json.dumps(audit.private,indent=2),encoding='utf-8')
        (args.out/'COVERAGE_DETAILS_PRIVATE.json').write_text(json.dumps(audit.private_gaps,indent=2),encoding='utf-8')
        print(json.dumps({'kind':args.kind,'findings':len(audit.findings),'gaps':len(audit.gaps),'counts':audit.counts,'hashes_equal':True}))
if __name__=='__main__':main()
