"""Bounded offline REGF reader. SAM exposes key names only, never values.

No hive loading, transaction-log replay, credentials, executables or writes.
"""
import struct


class PublicHive:
    # Metadata only: Windows CLSID namespaces can exceed 4096 children.
    MAX_SUBKEYS = 16384
    MAX_CELL_BYTES = 262144

    def __init__(self, path, role):
        if role not in ('SOFTWARE', 'SYSTEM', 'SAM_METADATA', 'USER_STARTUP'):
            raise ValueError('hive_role_not_permitted')
        self.role = role
        self.path_cache={}
        self.file = path if hasattr(path, 'read') and hasattr(path, 'seek') else open(path, 'rb')
        self.file.seek(0, 2)
        self.size = self.file.tell()
        self.file.seek(0)
        head = self.file.read(4096)
        if len(head) != 4096 or head[:4] != b'regf':
            self.close(); raise ValueError('invalid_hive_header')
        if struct.unpack_from('<I', head, 4)[0] != struct.unpack_from('<I', head, 8)[0]:
            self.close(); raise ValueError('hive_requires_log_recovery')
        self.root = struct.unpack_from('<I', head, 36)[0]

    def close(self):
        self.file.close()

    def cell(self, offset):
        if offset == 0xFFFFFFFF or offset < 0 or offset + 4100 > self.size:
            raise ValueError('cell_out_of_bounds')
        self.file.seek(4096 + offset)
        size = struct.unpack('<i', self.file.read(4))[0]
        if size >= 0 or -size < 8 or -size > self.MAX_CELL_BYTES or offset + 4096 - size > self.size:
            raise ValueError('invalid_cell_size')
        data = self.file.read(-size - 4)
        if len(data) != -size - 4:
            raise ValueError('truncated_cell')
        return data

    def key_name(self, offset):
        data = self.cell(offset)
        if len(data) < 76 or data[:2] != b'nk':
            raise ValueError('invalid_key')
        flags = struct.unpack_from('<H', data, 2)[0]
        if flags & 0x10:
            raise ValueError('registry_link_not_followed')
        length = struct.unpack_from('<H', data, 72)[0]
        if length > 512 or length + 76 > len(data):
            raise ValueError('key_name_size')
        return data[76:76 + length].decode('cp1252' if flags & 0x20 else 'utf-16-le')

    def index(self, offset, seen=None):
        seen = set() if seen is None else seen
        if offset in seen or len(seen) > 32:
            raise ValueError('index_cycle_or_depth')
        seen.add(offset)
        data = self.cell(offset)
        count = struct.unpack_from('<H', data, 2)[0]
        if count > self.MAX_SUBKEYS:
            raise ValueError('excessive_subkeys')
        kind = data[:2]
        width = 8 if kind in (b'lf', b'lh') else 4
        if kind not in (b'lf', b'lh', b'li', b'ri') or 4 + count * width > len(data):
            raise ValueError('invalid_index')
        result = []
        for i in range(count):
            child = struct.unpack_from('<I', data, 4 + i * width)[0]
            result.extend(self.index(child, seen) if kind == b'ri' else [child])
        if len(result) > self.MAX_SUBKEYS:
            raise ValueError('excessive_subkeys')
        return result

    def children(self, offset):
        data = self.cell(offset)
        self.key_name(offset)
        count = struct.unpack_from('<I', data, 20)[0]
        if count > self.MAX_SUBKEYS:
            raise ValueError('excessive_subkeys')
        if not count:
            return []
        result = self.index(struct.unpack_from('<I', data, 28)[0])
        if len(result) != count:
            raise ValueError('subkey_count_mismatch')
        return result

    def find(self, path):
        if not isinstance(path, str) or '..' in path or len(path) > 512:
            raise ValueError('invalid_registry_path')
        key=path.casefold()
        if key in self.path_cache:return self.path_cache[key]
        current = self.root
        if path=='':return current
        for name in path.split('\\'):
            matches = [c for c in self.children(current) if self.key_name(c).casefold() == name.casefold()]
            if len(matches) != 1:
                raise KeyError('key_missing_or_ambiguous')
            current = matches[0]
        if len(self.path_cache)>=65536:raise ValueError('registry_path_cache_bound')
        self.path_cache[key]=current
        return current

    def public_names(self, path):
        return [self.key_name(x) for x in self.children(self.find(path))]

    def value(self, path, name):
        if self.role == 'SAM_METADATA':
            raise PermissionError('SAM_values_and_credentials_forbidden')
        permitted = self.permitted(path,name)
        if not permitted:
            raise PermissionError('private_or_unapproved_registry_value')
        return self._value(path,name)

    def permitted(self,path,name):
        import re
        path=path.casefold();name=name.casefold()
        startup=(r'microsoft\windows\currentversion\run',r'microsoft\windows\currentversion\runonce',r'microsoft\windows\currentversion\policies\explorer\run')
        if self.role=='USER_STARTUP':
            return path in tuple('software\\'+x for x in startup) or (path==r'software\microsoft\windows nt\currentversion\windows' and name in ('load','run'))
        if self.role=='SYSTEM':
            return ((path=='select' and name in ('current','default','lastknowngood'))
                    or (re.fullmatch(r'controlset[0-9]{3}\\services\\[^\\]{1,256}',path) and name in ('start','type','imagepath','displayname','objectname','group','dependonservice','dependongroup'))
                    or (re.fullmatch(r'controlset[0-9]{3}\\services\\[^\\]{1,256}\\parameters',path) and name=='servicedll')
                    or (re.fullmatch(r'controlset[0-9]{3}\\control\\session manager\\environment',path) and name=='processor_architecture'))
        if self.role=='SOFTWARE':
            return (path in startup or path in tuple('wow6432node\\'+x for x in startup)
                    or (re.fullmatch(r'(?:wow6432node\\)?classes\\clsid\\\{[0-9a-f-]{36}\}\\(?:inprocserver32|localserver32)',path) and name=='')
                    or (path==r'microsoft\windows nt\currentversion\winlogon' and name in ('autoadminlogon','userinit','shell'))
                    or (path==r'microsoft\windows nt\currentversion' and name in ('productname','currentbuildnumber','displayversion','ubr','installationtype'))
                    or (path==r'microsoft\net framework setup\ndp\v4\full' and name=='release')
                    or (path==r'microsoft\powershell\3\powershellengine' and name=='powershellversion'))
        return False

    def public_value_names(self,path):
        # Validate the namespace before enumerating any values.
        if not self.permitted(path,'run') and not self.permitted(path,'_startup_probe_'):
            raise PermissionError('value_names_namespace_forbidden')
        key=self.cell(self.find(path));count,listing=struct.unpack_from('<II',key,36)
        if count>4096:raise ValueError('excessive_values')
        data=self.cell(listing) if count else b'';names=[]
        if len(data)<count*4:raise ValueError('value_list_bounds')
        for i in range(count):
            v=self.cell(struct.unpack_from('<I',data,i*4)[0])
            if len(v)<20 or v[:2]!=b'vk':raise ValueError('invalid_value')
            n=struct.unpack_from('<H',v,2)[0]
            if n>512 or len(v)<20+n:raise ValueError('value_name_bounds')
            names.append(v[20:20+n].decode('cp1252' if struct.unpack_from('<H',v,16)[0]&1 else 'utf-16-le'))
        return names

    def _value(self,path,name):
        # Permission was checked by value(); do not call this implementation directly.
        key = self.cell(self.find(path))
        return self._decode_value(key,name)

    def _decode_value(self,key,name):
        # Below is the bounded decoder shared with the earlier H1 reader.
        count, listing = struct.unpack_from('<II', key, 36)
        if count > 4096:
            raise ValueError('excessive_values')
        data = self.cell(listing) if count else b''
        if count * 4 > len(data):
            raise ValueError('value_list_bounds')
        for i in range(count):
            vk = self.cell(struct.unpack_from('<I', data, i * 4)[0])
            if len(vk) < 20 or vk[:2] != b'vk':
                raise ValueError('invalid_value')
            length = struct.unpack_from('<H', vk, 2)[0]
            if length > 512 or 20 + length > len(vk):
                raise ValueError('value_name_bounds')
            flags = struct.unpack_from('<H', vk, 16)[0]
            label = vk[20:20 + length].decode('cp1252' if flags & 1 else 'utf-16-le')
            if label.casefold() != name.casefold():
                continue
            size, offset, typ = struct.unpack_from('<III', vk, 4)
            inline = bool(size & 0x80000000); size &= 0x7FFFFFFF
            if size > 4096 or inline and size > 4:
                raise ValueError('public_value_size')
            value = vk[8:12][:size] if inline else self.cell(offset)[:size]
            if len(value) != size:
                raise ValueError('truncated_value')
            if typ == 4 and size == 4:
                return struct.unpack('<I', value)[0]
            if typ in (1, 2):
                return value.decode('utf-16-le').rstrip('\0')
            if typ == 7:
                return [x for x in value.decode('utf-16-le').rstrip('\0').split('\0') if x]
            raise ValueError('unsupported_public_value_type')
        raise KeyError('value_missing')
