"""Synthetic metadata only; no image, guest code, network or operational secrets."""
from pathlib import Path
import io,json,os,struct,sys,tempfile,unittest,uuid
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'lab/offline'))
from readers import ReadGuard,vdi_inheritance,safe_member,signals,Archive
from public_registry import PublicHive
from inspect_startup import Audit,windows,scan_run,linux
from extents import ExtReader

class HiveFixture:
    def __init__(self):
        self.b=bytearray(4096);self.b[:4]=b'regf';struct.pack_into('<II',self.b,4,1,1)
    def cell(self,value):
        pos=len(self.b)-4096;size=(len(value)+11)//8*8;self.b+=struct.pack('<i',-size)+value+bytes(size-4-len(value));return pos
    def value(self,name,value):
        b=bytearray(20);b[:2]=b'vk';struct.pack_into('<H',b,2,len(name));struct.pack_into('<H',b,16,1)
        if isinstance(value,int):struct.pack_into('<III',b,4,0x80000004,value,4)
        else:
            data=(value+'\0').encode('utf-16-le');struct.pack_into('<III',b,4,len(data),self.cell(data),1)
        return self.cell(b+name.encode())
    def key(self,name,children=(),values=()):
        idx=self.cell(b'li'+struct.pack('<H',len(children))+b''.join(struct.pack('<I',x) for x in children)) if children else 0xffffffff
        vals=self.cell(b''.join(struct.pack('<I',x) for x in values)) if values else 0xffffffff
        b=bytearray(76);b[:2]=b'nk';struct.pack_into('<H',b,2,32);struct.pack_into('<II',b,20,len(children),0);struct.pack_into('<I',b,28,idx);struct.pack_into('<II',b,36,len(values),vals);struct.pack_into('<H',b,72,len(name));return self.cell(b+name.encode())
    def finish(self,root):struct.pack_into('<I',self.b,36,root);return bytes(self.b)
    @classmethod
    def system(cls):
        f=cls();services=[]
        for name,command in [('BERGASENTINELAGENT',r'C:\Lab\agent.exe'),('OtherWrapper','python.exe -m BERGA_SENTINEL')]:
            services.append(f.key(name,values=[f.value('Start',2),f.value('Type',16),f.value('ImagePath',command)]))
        control=f.key('ControlSet002',[f.key('Services',services)])
        select=f.key('Select',values=[f.value(n,2) for n in ('Current','Default','LastKnownGood')])
        return f.finish(f.key('SYSTEM',[select,control]))
    @classmethod
    def software(cls):
        f=cls();return f.finish(f.key('SOFTWARE'))

def layers():
    p=bytearray(1024);c=bytearray(1024)
    for b in (p,c):
        struct.pack_into('<II',b,64,0xbeda107f,0x10001);struct.pack_into('<I',b,76,4)
        struct.pack_into('<II',b,340,512,1024);struct.pack_into('<Q',b,368,8192);struct.pack_into('<IIII',b,376,4096,0,2,0)
        struct.pack_into('<II',b,512,0xffffffff,0xffffffff)
    p[392:408]=uuid.UUID('11111111-1111-4111-8111-111111111111').bytes_le
    p[408:424]=uuid.UUID('22222222-2222-4222-8222-222222222222').bytes_le
    c[392:408]=uuid.UUID('33333333-3333-4333-8333-333333333333').bytes_le
    c[424:440]=p[392:408];c[440:456]=p[408:424];return c,p

class OfflineTests(unittest.TestCase):
    def test_empty_differencing_layer_proves_inheritance(self):
        c,p=layers();self.assertTrue(vdi_inheritance(io.BytesIO(c),io.BytesIO(p))['logical_equivalence_proven'])
    def test_zero_blocks_are_not_inherited_even_with_zero_allocated(self):
        c,p=layers();struct.pack_into('<I',c,512,0xfffffffe);self.assertFalse(vdi_inheritance(io.BytesIO(c),io.BytesIO(p))['logical_equivalence_proven'])
    def test_allocated_blocks_are_not_inherited(self):
        c,p=layers();struct.pack_into('<I',c,388,1);self.assertFalse(vdi_inheritance(io.BytesIO(c),io.BytesIO(p))['logical_equivalence_proven'])
    def test_changed_parent_modification_uuid_fails_closed(self):
        c,p=layers();c[440]=99;self.assertRaises(ValueError,vdi_inheritance,io.BytesIO(c),io.BytesIO(p))
    def test_wrong_parent_uuid_fails_closed(self):
        c,p=layers();c[424]=99;self.assertRaises(ValueError,vdi_inheritance,io.BytesIO(c),io.BytesIO(p))
    def test_truncated_map_fails_closed(self):
        c,p=layers();self.assertRaises(ValueError,vdi_inheritance,io.BytesIO(c[:515]),io.BytesIO(p))
    def test_bad_version_fails_closed(self):
        c,p=layers();c[68]=0;self.assertRaises(ValueError,vdi_inheritance,io.BytesIO(c),io.BytesIO(p))
    def test_inconsistent_block_count_fails_closed(self):
        c,p=layers();struct.pack_into('<I',c,384,3);self.assertRaises(ValueError,vdi_inheritance,io.BytesIO(c),io.BytesIO(p))
    def test_case_insensitive_matching_and_other_service_names(self):
        self.assertIn('sentinel',signals('BERGASENTINELAGENT'))
        class Fake:
            cache={};calls=0;kind='NTFS'
            def listing(self,patterns):return '',[]
            def read(self,name,*args):return HiveFixture.system() if name.endswith('/SYSTEM') else HiveFixture.software()
        result=windows(Fake()).summary();self.assertEqual(result['counts']['services_scanned'],2);self.assertEqual(len(result['findings']),2)
    def test_unknown_control_set_and_arbitrary_service_public_fields_allowed(self):
        h=PublicHive(io.BytesIO(HiveFixture.system()),'SYSTEM')
        self.assertEqual(h.value(r'controlset002\services\OTHERWRAPPER','imagepath'),'python.exe -m BERGA_SENTINEL')
        self.assertEqual(h.value('Select','Default'),2)
    def test_large_public_clsid_metadata_is_bounded_but_readable(self):
        f=HiveFixture();children=[f.key('PUBLIC-%05d'%i) for i in range(6868)]
        root=f.key('SOFTWARE',[f.key('Classes',[f.key('CLSID',children)])])
        h=PublicHive(io.BytesIO(f.finish(root)),'SOFTWARE')
        self.assertEqual(len(h.public_names(r'Classes\CLSID')),6868)
        self.assertRaises(PermissionError,h.value,r'Classes\CLSID','PrivateToken')
    def test_metadata_above_bound_fails_before_index_read(self):
        f=HiveFixture();root=f.key('SOFTWARE')
        struct.pack_into('<I',f.b,4096+root+4+20,PublicHive.MAX_SUBKEYS+1)
        h=PublicHive(io.BytesIO(f.finish(root)),'SOFTWARE')
        with self.assertRaisesRegex(ValueError,'excessive_subkeys'):h.public_names('')
    def test_wow6432_startup_is_scanned_without_broadening_private_values(self):
        f=HiveFixture();run=f.key('Run',values=[f.value('SYNTHETIC','BERGA_SENTINEL')])
        branch=f.key('WOW6432Node',[f.key('Microsoft',[f.key('Windows',[f.key('CurrentVersion',[run])])])])
        h=PublicHive(io.BytesIO(f.finish(f.key('SOFTWARE',[branch]))),'SOFTWARE')
        class Fake: calls=0;kind='NTFS'
        a=Audit(Fake());scan_run(a,h,'WOW6432Node\\','machine_WOW6432_Run')
        self.assertEqual(len(a.findings),1)
        self.assertRaises(PermissionError,h.value,r'WOW6432Node\Private','Token')
    def test_shell_login_metadata_is_included_without_execution(self):
        class Fake:
            calls=0;kind='Ext'
            def listing(self,patterns):
                assert 'home/*/.profile' in patterns
                return '',[{'Path':'home/SYNTHETIC/.profile'}]
            def read(self,name,maximum):return b'# BERGA_SENTINEL startup metadata'
        a=linux(Fake());self.assertEqual(len(a.findings),1)
    def test_defaultpassword_and_private_namespaces_denied(self):
        for role,path,key in [('SOFTWARE',r'Microsoft\Windows NT\CurrentVersion\Winlogon','DefaultPassword'),('SYSTEM',r'ControlSet002\Services\OtherWrapper\Parameters','Password'),('SAM_METADATA','SAM','F'),('USER_STARTUP',r'Software\Private','Token')]:
            h=PublicHive(io.BytesIO(HiveFixture.software()),role)
            self.assertRaises(PermissionError,h.value,path,key)
    def test_dirty_hive_never_replayed(self):
        b=bytearray(HiveFixture.system());struct.pack_into('<I',b,8,2);self.assertRaises(ValueError,PublicHive,io.BytesIO(b),'SYSTEM')
    def test_traversal_absolute_and_ads_members_denied(self):
        for x in ('../outside','/etc/shadow','C:/outside','file:stream','a/../../b','a\x00b'):self.assertRaises(ValueError,safe_member,x)
    def test_summary_never_exposes_raw_commands(self):
        class Fake: calls=0
        a=Audit(Fake());a.finding('service','PUBLIC-ID','SENTINEL --synthetic-argument MARKER_DO_NOT_EXPORT')
        self.assertNotIn('MARKER_DO_NOT_EXPORT',json.dumps(a.summary()))
    def test_ext4_literal_backslash_alias_is_a_gap_not_a_separator(self):
        a=Archive(Path('unused'),Path('unused'),'Ext')
        a.cache={'etc/unit.service':{'Symbolic Link':r'snap-firmware\x2dupdater.mount'}}
        with self.assertRaisesRegex(ValueError,'ext4_escaped_alias_unresolved'):
            a.resolve('etc/unit.service')
    def test_wrapper_resolves_image_alias_without_host_execution(self):
        class Fake:
            calls=0;kind='Ext'
            def resolve(self,name):
                assert name=='lib/init/vars.sh'
                return 'usr/lib/init/vars.sh'
            def read(self,name,maximum):
                assert name=='usr/lib/init/vars.sh'
                return b'# PUBLIC BERGA wrapper metadata'
        a=Audit(Fake());a.wrap('. /lib/init/vars.sh','init')
        self.assertEqual(a.counts['referenced_wrappers_read'],1)
        self.assertEqual(len(a.findings),1);self.assertEqual(a.gaps,[])
    def test_regular_read_handle_is_never_writable(self):
        if os.name!='nt':
            with self.assertRaises(RuntimeError):ReadGuard(Path('/synthetic')).__enter__()
            return
        with tempfile.TemporaryDirectory() as root:
            p=Path(root)/'synthetic.bin';p.write_bytes(b'PUBLIC SYNTHETIC')
            with ReadGuard(p) as g:self.assertRaises(io.UnsupportedOperation,g.file.write,b'NO')
            self.assertEqual(p.read_bytes(),b'PUBLIC SYNTHETIC')

class ExtentTests(unittest.TestCase):
    def image(self):
        b=bytearray(20*1024);s=1024
        struct.pack_into('<H',b,s+56,0xef53);struct.pack_into('<I',b,s+40,16);struct.pack_into('<H',b,s+88,128)
        struct.pack_into('<I',b,2048+8,5)
        node=5*1024;struct.pack_into('<H',b,node,0x81a4);struct.pack_into('<I',b,node+4,6);struct.pack_into('<I',b,node+32,0x80000)
        struct.pack_into('<HHHH',b,node+40,0xf30a,1,4,0);struct.pack_into('<IHHI',b,node+52,0,1,0,10)
        b[10240:10246]=b'PUBLIC';return b
    def test_regular_extent_read(self):
        self.assertEqual(ExtReader(io.BytesIO(self.image()),0).read(1,6,10),b'PUBLIC')
    def test_expected_size_binding(self):
        self.assertRaises(ValueError,ExtReader(io.BytesIO(self.image()),0).read,1,7,10)
    def test_output_bound(self):
        self.assertRaises(ValueError,ExtReader(io.BytesIO(self.image()),0).read,1,6,5)
    def test_uninitialized_extent_returns_zeroes(self):
        b=self.image();struct.pack_into('<H',b,5120+56,32769)
        self.assertEqual(ExtReader(io.BytesIO(b),0).read(1,6,10),bytes(6))
    def test_outside_device_extent_denied(self):
        b=self.image();struct.pack_into('<I',b,5120+60,999999)
        self.assertRaises(ValueError,ExtReader(io.BytesIO(b),0).read,1,6,10)
    def test_unsupported_inode_features_denied(self):
        b=self.image();struct.pack_into('<I',b,5120+32,0x10080000)
        self.assertRaises(ValueError,ExtReader(io.BytesIO(b),0).read,1,6,10)
    def test_bad_magic_denied(self):
        b=self.image();b[1080]=0;self.assertRaises(ValueError,ExtReader,io.BytesIO(b),0)
