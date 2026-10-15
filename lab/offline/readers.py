"""Bounded regular-file readers. No mounting, VM control, repair or journal replay."""
import ctypes,hashlib,io,math,os,posixpath,re,struct,subprocess,uuid
from pathlib import Path,PurePosixPath

class ReadGuard:
    """Windows share-read denies writers for the entire inspection lifetime."""
    def __init__(self,path):self.path=Path(path);self.file=None
    def __enter__(self):
        if os.name!='nt':raise RuntimeError('share_read_exclusion_requires_windows')
        spelling=str(self.path)
        if not re.match(r'^[A-Za-z]:[\\/]',spelling) or ':' in spelling[2:] or spelling.startswith('\\\\'):raise ValueError('local_absolute_file_required')
        kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        if kernel.GetDriveTypeW(ctypes.c_wchar_p(self.path.anchor))!=3:raise ValueError('fixed_local_drive_required')
        if self.path.is_symlink() or not self.path.is_file():raise ValueError('regular_file_required')
        if os.name=='nt':
            from ctypes import wintypes
            import msvcrt
            k=ctypes.WinDLL('kernel32',use_last_error=True)
            k.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
            k.CreateFileW.restype=wintypes.HANDLE
            h=k.CreateFileW(str(self.path.resolve()),0x80000000,1,None,3,0,None)
            if h==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
            self.file=os.fdopen(msvcrt.open_osfhandle(h,os.O_RDONLY|os.O_BINARY),'rb',buffering=0)
        else:
            # POSIX permits a second writer despite a read FD. Do not claim the
            # Windows writer-exclusion gate there without a separate mechanism.
            raise RuntimeError('share_read_exclusion_requires_windows')
        return self
    def __exit__(self,*exc):self.file.close()
    def sha256(self):
        self.file.seek(0);h=hashlib.sha256()
        for block in iter(lambda:self.file.read(8*1024*1024),b''):h.update(block)
        return h.hexdigest()

def vdi_inheritance(child,parent):
    """Prove a differencing layer inherits every logical block, including zeros."""
    def header(f):
        f.seek(0);b=f.read(512)
        if len(b)!=512 or struct.unpack_from('<II',b,64)!=(0xbeda107f,0x10001):raise ValueError('unsupported_vdi')
        return b
    c=header(child);p=header(parent)
    typ=struct.unpack_from('<I',c,76)[0];offset,data=struct.unpack_from('<II',c,340)
    size=struct.unpack_from('<Q',c,368)[0];block,extra,count,allocated=struct.unpack_from('<IIII',c,376)
    if typ!=4 or struct.unpack_from('<I',c,80)[0]!=0 or extra!=0:raise ValueError('unsupported_vdi_layer')
    if block<4096 or count!=math.ceil(size/block) or count>1048576 or offset<512 or data<offset+count*4:raise ValueError('vdi_bounds')
    if size!=struct.unpack_from('<Q',p,368)[0] or c[424:440]!=p[392:408] or c[440:456]!=p[408:424]:raise ValueError('vdi_parent_binding')
    child.seek(offset);mapping=child.read(count*4)
    if len(mapping)!=count*4:raise ValueError('vdi_map_truncated')
    inherited=allocated==0 and all(x[0]==0xffffffff for x in struct.iter_unpack('<I',mapping))
    return {'logical_equivalence_proven':inherited,'logical_bytes':size,'blocks':count,'allocated':allocated,
            'zero_or_changed_map_entries':sum(x[0]!=0xffffffff for x in struct.iter_unpack('<I',mapping)),
            'child_uuid':str(uuid.UUID(bytes_le=c[392:408])),'parent_uuid':str(uuid.UUID(bytes_le=p[392:408])),
            'proof':'all entries FREE/inherit, not merely cBlocksAllocated==0; parent UUID+modification UUID+size match'}

def safe_member(name):
    name=name.replace('\\','/');p=PurePosixPath(name)
    if not name or name.startswith('-') or p.is_absolute() or '..' in p.parts or ':' in name or any(ord(c)<32 for c in name):raise ValueError('unsafe_archive_member')
    return p.as_posix()

class Archive:
    """Read only: CLI commands l and e -so. No destination extraction paths."""
    def __init__(self,tool,image,kind):
        self.tool=Path(tool);self.image=Path(image);self.kind=kind
        if kind not in ('NTFS','Ext'):raise ValueError('format_not_allowed')
        self.cache={};self.calls=0;self.ext=None;self.fast_reads=0;self.fast_compared=0;self.metadata=None;self.metadata_alias_reads=0
    def _run(self,args,maximum):
        self.calls+=1
        with subprocess.Popen([str(self.tool),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE) as p:
            # A matching listing bounds extraction length before e -so. Stderr
            # is suppressed and not persisted: it can contain private paths.
            import threading
            errors=[]
            def drain():
                for block in iter(lambda:p.stderr.read(65536),b''):
                    if len(errors)<2:errors.append(len(block))
            t=threading.Thread(target=drain);t.start()
            result=[]
            def output():
                data=p.stdout.read(maximum+1);result.append(data)
                if len(data)>maximum:p.kill()
            o=threading.Thread(target=output);o.start()
            try:code=p.wait(timeout=120)
            except subprocess.TimeoutExpired:p.kill();p.wait();t.join();o.join();raise ValueError('archive_timeout') from None
            t.join();o.join();out=result[0]
            if len(out)>maximum:raise ValueError('archive_output_bound')
            if code!=0:raise ValueError('archive_read_failed_'+str(code))
            return out
    def listing(self,patterns):
        args=['l','-slt','-sccUTF-8','-bd','-t'+self.kind]
        if self.kind=='NTFS':args.append('-ssc-')
        args.extend(['--',str(self.image),*patterns])
        data=self._run(args,32*1024*1024).decode('utf-8',errors='strict')
        if '\n----------\n' not in data.replace('\r',''):raise ValueError('archive_listing_contract')
        head,body=data.replace('\r','').split('\n----------\n',1)
        entries=[]
        for block in body.split('\n\n'):
            fields={line.split(' = ',1)[0]:line.split(' = ',1)[1] for line in block.splitlines() if ' = ' in line}
            if 'Path' not in fields:continue
            name=safe_member(fields['Path']);fields['Path']=name
            entries.append(fields);self.cache[name]=fields
        return head,entries
    def read(self,name,maximum=131072):
        name=safe_member(name)
        def matches():return [n for n in self.cache if n==name or self.kind=='NTFS' and n.casefold()==name.casefold()]
        found=matches()
        if not found:self.listing([name]);found=matches()
        if not found:raise FileNotFoundError('member_missing')
        if len(found)!=1:raise ValueError('ambiguous_member')
        name=found[0]
        entry=self.cache[name]
        if entry.get('Folder')=='+':raise ValueError('not_regular_member')
        if entry.get('Symbolic Link'):raise ValueError('symlink_requires_explicit_resolution')
        size=int(entry.get('Size','-1'))
        if not 0<=size<=maximum:raise ValueError('member_size_bound')
        if self.ext is not None and 'iNode' in entry:
            out=self.ext.read(int(entry['iNode']),size,maximum);self.fast_reads+=1
            if self.fast_compared<16:
                reference=self._extract(name,maximum)
                if out!=reference:raise ValueError('independent_ext4_read_mismatch')
                self.fast_compared+=1
            return out
        return self._extract(name,maximum)
    def read_unit_alias(self,name,maximum=1048576):
        """Read a public unit alias using actual dirents and independent inode binding."""
        if self.kind!='Ext' or self.metadata is None:
            raise ValueError('ext4_dirent_reader_not_enabled')
        entry=self.cache.get(safe_member(name))
        if not entry or not entry.get('Symbolic Link') or not re.fullmatch('[0-9]{1,12}',entry.get('iNode','')):
            raise ValueError('metadata_archive_link_required')
        number=int(entry['iNode'])
        actual=self.metadata.bind_archive_entry(name,number)
        target=self.metadata.payload(number,0xa000,4096).decode('utf-8',errors='strict')
        if target!=entry['Symbolic Link']:
            raise ValueError('metadata_archive_link_mismatch')
        member,data=self.metadata.read_public(actual,maximum)
        self.metadata_alias_reads+=1
        return data

    def _extract(self,name,maximum):
        size=int(self.cache[name].get('Size','-1'))
        out=self._run(['e','-so','-bso0','-bsp0','-bd','-spd','-t'+self.kind,'--',str(self.image),name],maximum)
        if len(out)!=size:raise ValueError('member_length_mismatch')
        return out
    def resolve(self,name):
        name=safe_member(name)
        for _ in range(16):
            parts=name.split('/');changed=False
            for i in range(len(parts)):
                prefix='/'.join(parts[:i+1]);entry=self.cache.get(prefix)
                if entry and entry.get('Symbolic Link'):
                    target=entry['Symbolic Link']
                    # Windows 7-Zip can spell ext4 literal backslashes as '_'.
                    # Never turn a systemd \xNN escape into a path separator or
                    # guess an underscore mapping: retain a coverage gap.
                    if self.kind=='Ext' and '\\' in target:
                        raise ValueError('ext4_escaped_alias_unresolved')
                    if target=='/dev/null':return None
                    target=target.lstrip('/') if target.startswith('/') else posixpath.join(posixpath.dirname(prefix),target)
                    name=safe_member(posixpath.normpath(posixpath.join(target,*parts[i+1:])))
                    changed=True;break
            if not changed:return name
        raise ValueError('image_symlink_cycle_or_limit')

def signals(value):
    text=value.casefold()
    return sorted({x for x in ('sentinel','berga','berga_sentinel') if x in text})

def check_volume(file,kind):
    # Known partition layouts are checked, not guessed from a successful listing.
    if kind=='NTFS':
        offset=2048*512;file.seek(offset);boot=file.read(512)
        if boot[3:11]!=b'NTFS    ':raise ValueError('ntfs_layout')
        sector=struct.unpack_from('<H',boot,11)[0];cluster=sector*boot[13]
        mft=struct.unpack_from('<Q',boot,48)[0]*cluster
        encoding=struct.unpack_from('<b',boot,64)[0];record=(1<<-encoding) if encoding<0 else encoding*cluster
        file.seek(offset+mft+record*3);b=bytearray(file.read(record))
        if b[:4]!=b'FILE':raise ValueError('ntfs_volume_record')
        usa,count=struct.unpack_from('<HH',b,4);seq=b[usa:usa+2]
        if count!=record//sector+1 or usa+count*2>len(b):raise ValueError('ntfs_fixups')
        for i in range(1,count):
            end=i*sector
            if b[end-2:end]!=seq:raise ValueError('ntfs_fixup_mismatch')
            b[end-2:end]=b[usa+i*2:usa+i*2+2]
        pos=struct.unpack_from('<H',b,20)[0];found=False
        while pos+16<=len(b):
            typ,length=struct.unpack_from('<II',b,pos)
            if typ==0xffffffff:break
            if length<24 or pos+length>len(b):raise ValueError('ntfs_attribute_bounds')
            if typ==0x70:
                if b[pos+8]:raise ValueError('ntfs_nonresident_volume_info')
                size,off=struct.unpack_from('<IH',b,pos+16)
                if size<12 or off+size>length:raise ValueError('ntfs_volume_flags_bounds')
                flags=struct.unpack_from('<H',b,pos+off+10)[0];found=True
                if flags:raise ValueError('ntfs_flags_not_clean')
            pos+=length
        if not found:raise ValueError('ntfs_volume_info_missing')
        return {'kind':'NTFS','offset':offset,'flags':0,'journal_replayed':False}
    offset=4096*512;file.seek(offset+1024);b=file.read(1024)
    if len(b)!=1024 or struct.unpack_from('<H',b,56)[0]!=0xef53:raise ValueError('ext4_layout')
    state=struct.unpack_from('<H',b,58)[0];flags=struct.unpack_from('<I',b,96)[0]
    if state!=1 or flags&4:raise ValueError('ext4_unclean_or_recovery')
    return {'kind':'Ext','offset':offset,'state':state,'needs_recovery':False,'journal_replayed':False}
