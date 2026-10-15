"""Synthetic ext4 metadata; no mounting, device access or guest execution."""
from pathlib import Path
import io,struct,sys,unittest,os,tempfile,hashlib
from unittest.mock import patch
from contextlib import redirect_stderr
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lab/offline'))
from ext4_metadata import MetadataNavigator
from readers import ReadGuard,check_volume,Archive
from inspect_startup import main as inspection_main

class MetadataFixture:
    def __init__(self):
        self.b=bytearray(24*1024);s=1024
        struct.pack_into('<I',self.b,s,16);struct.pack_into('<I',self.b,s+4,24)
        struct.pack_into('<H',self.b,s+58,1);struct.pack_into('<H',self.b,s+56,0xef53);struct.pack_into('<I',self.b,s+40,16);struct.pack_into('<H',self.b,s+88,128)
        struct.pack_into('<I',self.b,2048+8,5)
        self.directory(2,10,[('etc',3,2),('private',10,2)])
        self.directory(3,11,[('systemd',4,2)])
        self.directory(4,12,[('system',5,2)])
        self.directory(5,13,[(r'snap-unit\x2dname.service',6,1),('alias.service',7,7),('cycleA.service',8,7),('cycleB.service',9,7),('unsafe.service',12,7),('masked.service',13,7),('escape.service',14,7),(r'link\x2dname.service',15,7)])
        self.regular(6,14,b'[Unit]\nDescription=PUBLIC SYNTHETIC\n')
        self.link(15,r'snap-unit\x2dname.service');self.link(7,r'snap-unit\x2dname.service');self.link(8,'cycleB.service');self.link(9,'cycleA.service')
        self.directory(10,15,[('secret.service',11,1)]);self.regular(11,16,b'SYNTHETIC_PRIVATE_PAYLOAD')
        self.link(12,'/private/secret.service');self.link(13,'/dev/null');self.link(14,'../../../../../../private/secret.service')
    def inode_offset(self,n):return 5120+(n-1)*128
    def inode(self,n,kind,size,block=None):
        pos=self.inode_offset(n);struct.pack_into('<H',self.b,pos,kind|0o644);struct.pack_into('<I',self.b,pos+4,size)
        if block is not None:
            struct.pack_into('<I',self.b,pos+32,0x80000);struct.pack_into('<HHHH',self.b,pos+40,0xf30a,1,4,0);struct.pack_into('<IHHI',self.b,pos+52,0,1,0,block)
        return pos
    def regular(self,n,block,data):
        self.inode(n,0x8000,len(data),block);self.b[block*1024:block*1024+len(data)]=data
    def link(self,n,target):
        b=target.encode();assert len(b)<=60;pos=self.inode(n,0xa000,len(b));self.b[pos+40:pos+40+len(b)]=b
    def directory(self,n,block,entries):
        self.inode(n,0x4000,1024,block);pos=block*1024;end=pos+1024
        for i,(name,ino,typ) in enumerate(entries):
            b=name.encode();length=((len(b)+11)//4)*4 if i<len(entries)-1 else end-pos
            struct.pack_into('<IHBB',self.b,pos,ino,length,len(b),typ);self.b[pos+8:pos+8+len(b)]=b;pos+=length
    def navigator(self):return MetadataNavigator(io.BytesIO(self.b),0)

class MetadataTests(unittest.TestCase):
    def test_literal_backslash_unit_is_not_a_host_separator(self):
        n=MetadataFixture().navigator();m,b=n.read_public('etc/systemd/system/alias.service')
        self.assertEqual(m['path'],r'etc/systemd/system/snap-unit\x2dname.service');self.assertIn(b'PUBLIC SYNTHETIC',b)
    def test_direct_name_and_alias_bind_to_same_inode(self):
        n=MetadataFixture().navigator();self.assertEqual(n.resolve('etc/systemd/system/alias.service')['inode'],n.resolve(r'etc/systemd/system/snap-unit\x2dname.service')['inode'])
    def test_sanitized_archive_spelling_binds_by_inode_only(self):
        n=MetadataFixture().navigator()
        actual=n.bind_archive_entry('etc/systemd/system/link_x2dname.service',15)
        self.assertEqual(actual,r'etc/systemd/system/link\x2dname.service')
        self.assertIn(b'PUBLIC SYNTHETIC',n.read_public(actual)[1])
    def test_wrong_archive_inode_is_not_guessed(self):
        self.assertRaises(ValueError,MetadataFixture().navigator().bind_archive_entry,'etc/systemd/system/link_x2dname.service',16)
    def test_multiple_names_for_inode_remain_ambiguous(self):
        f=MetadataFixture();f.directory(5,13,[('one.service',15,7),('two.service',15,7)])
        self.assertRaises(ValueError,f.navigator().bind_archive_entry,'etc/systemd/system/one.service',15)
    def archive_fixture(self):
        a=Archive(Path('unused'),Path('unused'),'Ext');a.metadata=MetadataFixture().navigator()
        name='etc/systemd/system/link_x2dname.service'
        a.cache[name]={'Path':name,'iNode':'15','Symbolic Link':r'snap-unit\x2dname.service'}
        return a,name
    def test_archive_inode_and_raw_link_both_bind_before_read(self):
        a,name=self.archive_fixture();self.assertIn(b'PUBLIC SYNTHETIC',a.read_unit_alias(name));self.assertEqual(a.metadata_alias_reads,1)
    def test_archive_link_mismatch_is_not_accepted(self):
        a,name=self.archive_fixture();a.cache[name]['Symbolic Link']='foreign.service'
        with self.assertRaisesRegex(ValueError,'link_mismatch'):a.read_unit_alias(name)
    def test_archive_feature_is_opt_in(self):
        a,name=self.archive_fixture();a.metadata=None
        with self.assertRaisesRegex(ValueError,'not_enabled'):a.read_unit_alias(name)
    def test_cli_rejects_ext4_flag_for_ntfs_without_creating_output(self):
        with tempfile.TemporaryDirectory() as folder:
            out=Path(folder)/'out'
            args=['inspect','--tool','unused','--image','unused','--kind','NTFS','--expected-sha256','0'*64,'--out',str(out),'--ext4-dirents']
            with patch.object(sys,'argv',args),redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as e:inspection_main()
            self.assertEqual(e.exception.code,2);self.assertFalse(out.exists())
    def test_mask_requires_no_device_read(self):
        m,b=MetadataFixture().navigator().read_public('etc/systemd/system/masked.service');self.assertTrue(m['masked']);self.assertIsNone(b)
    def test_private_namespace_is_never_read(self):
        n=MetadataFixture().navigator();original=n.reader.at
        def check(offset,size):
            self.assertNotEqual(offset,16*1024,'Private payload must not be read')
            return original(offset,size)
        n.reader.at=check
        self.assertRaises(PermissionError,n.read_public,'etc/systemd/system/unsafe.service')
        self.assertRaises(PermissionError,n.read_public,'private/secret.service')
    def test_cycle_fails_with_bound(self):
        with self.assertRaisesRegex(ValueError,'symlink_cycle_or_limit'):MetadataFixture().navigator().resolve('etc/systemd/system/cycleA.service')
    def test_root_escape_fails(self):
        with self.assertRaisesRegex(ValueError,'path_escape'):MetadataFixture().navigator().resolve('etc/systemd/system/escape.service')
    def test_missing_member_is_not_reported_safe(self):
        self.assertRaises(FileNotFoundError,MetadataFixture().navigator().resolve,'etc/systemd/system/not-present.service')
    def test_posix_lookup_remains_case_sensitive(self):
        self.assertRaises(FileNotFoundError,MetadataFixture().navigator().resolve,'ETC/systemd/system/alias.service')
    def test_corrupt_record_fails(self):
        f=MetadataFixture();struct.pack_into('<H',f.b,10*1024+4,2);self.assertRaises(ValueError,f.navigator().resolve,'etc')
    def test_duplicate_name_fails(self):
        f=MetadataFixture();f.directory(2,10,[('etc',3,2),('etc',10,2)]);self.assertRaises(ValueError,f.navigator().resolve,'etc')
    def test_dirent_type_mismatch_fails(self):
        f=MetadataFixture();f.b[10*1024+7]=1;self.assertRaises(ValueError,f.navigator().resolve,'etc')
    def test_encrypted_metadata_is_not_decoded(self):
        f=MetadataFixture();struct.pack_into('<I',f.b,f.inode_offset(2)+32,0x80800);self.assertRaises(ValueError,f.navigator().resolve,'etc')
    def test_casefold_metadata_fails_closed(self):
        f=MetadataFixture();struct.pack_into('<I',f.b,f.inode_offset(2)+32,0x40080000);self.assertRaises(ValueError,f.navigator().resolve,'etc')
    def test_output_size_limit(self):
        self.assertRaises(ValueError,MetadataFixture().navigator().read_public,'etc/systemd/system/alias.service',2)
    def test_directory_size_limit(self):
        f=MetadataFixture();struct.pack_into('<I',f.b,f.inode_offset(2)+4,MetadataNavigator.MAX_DIRECTORY+1);self.assertRaises(ValueError,f.navigator().resolve,'etc')
    def test_filesystem_bounds_fail(self):
        f=MetadataFixture();struct.pack_into('<I',f.b,1028,1000);self.assertRaises(ValueError,f.navigator)
    def test_inode_bounds_fail(self):
        self.assertRaises(ValueError,MetadataFixture().navigator().node,17)
    def test_path_component_bound(self):
        self.assertRaises(ValueError,MetadataFixture().navigator().resolve,'/'.join(['a']*65))
    def test_control_character_path_fails(self):
        self.assertRaises(ValueError,MetadataFixture().navigator().resolve,'etc/\x00bad')
    def test_extent_budget_fails_before_excessive_walk(self):
        r=MetadataFixture().navigator().reader;b=struct.pack('<HHHHI',0xf30a,8193,8193,0,0)+bytes(8193*12)
        with self.assertRaisesRegex(ValueError,'extent_budget'):r.spans(b)
    def test_same_read_guard_path_blocks_writers_and_preserves_hash(self):
        if os.name!='nt':
            self.assertRaises(RuntimeError,ReadGuard(Path('/synthetic')).__enter__)
            return
        raw=bytes(2*1024*1024)+bytes(MetadataFixture().b)
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'synthetic.raw';p.write_bytes(raw)
            with p.open('r+b'):pass
            before=hashlib.sha256(raw).hexdigest()
            with ReadGuard(p) as g:
                self.assertEqual(g.sha256(),before)
                volume=check_volume(g.file,'Ext')
                n=MetadataNavigator(g.file,volume['offset'])
                self.assertIn(b'PUBLIC SYNTHETIC',n.read_public('etc/systemd/system/alias.service')[1])
                self.assertRaises(io.UnsupportedOperation,g.file.write,b'X')
                with self.assertRaises(PermissionError) as denied:p.open('r+b')
                # CRT open may discard Win32 winerror; confirm sharing refusal
                # through CreateFileW rather than treating ambiguous errno13 as32.
                import ctypes
                from ctypes import wintypes
                kernel=ctypes.WinDLL('kernel32',use_last_error=True)
                kernel.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
                kernel.CreateFileW.restype=wintypes.HANDLE
                handle=kernel.CreateFileW(str(p),0x40000000,1,None,3,0,None)
                error=ctypes.get_last_error()
                if handle!=ctypes.c_void_p(-1).value:
                    kernel.CloseHandle.argtypes=[wintypes.HANDLE]
                    kernel.CloseHandle(handle)
                    self.fail('Unexpected writable native handle')
                self.assertIn(error,(32,33))
                self.assertEqual(g.sha256(),before)
            with p.open('r+b'):pass
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(),before)
    def test_extent_outside_filesystem_fails(self):
        f=MetadataFixture();struct.pack_into('<I',f.b,f.inode_offset(6)+60,999);self.assertRaises(ValueError,f.navigator().read_public,'etc/systemd/system/alias.service')

if __name__=='__main__':unittest.main()
