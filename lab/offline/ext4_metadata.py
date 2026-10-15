"""Bounded ext4 startup metadata navigation, including literal POSIX backslashes.

No mounting, write API, journal replay, host-path extraction or guest execution.
Only regular files within explicit startup namespaces can be read by read_public.
Filesystem checksums are not independently authenticated by this reader; the input
must already pass the caller's reference-hash, clean-volume and writer-exclusion gates.
"""
import re
import struct
from extents import ExtReader

class _MetadataReader(ExtReader):
    def spans(self, data, depth=None, seen=None):
        if seen is None:
            self._extent_budget = [0, 0]
        self._extent_budget[0] += 1
        if len(data) >= 4:
            self._extent_budget[1] += struct.unpack_from('<H', data, 2)[0]
        if self._extent_budget[0] > 128 or self._extent_budget[1] > 8192:
            raise ValueError('metadata_extent_budget')
        return super().spans(data, depth, seen)

class MetadataNavigator:
    MAX_DIRECTORY = 4 * 1024 * 1024
    MAX_COMPONENTS = 64
    MAX_LINKS = 16

    def __init__(self, file, offset):
        self.reader = _MetadataReader(file, offset)
        s = self.reader.at(1024, 1024)
        self.inodes = struct.unpack_from('<I', s, 0)[0]
        blocks = struct.unpack_from('<I', s, 4)[0]
        if struct.unpack_from('<I', s, 96)[0] & 0x80:
            blocks |= struct.unpack_from('<I', s, 336)[0] << 32
        if not self.inodes or not blocks or offset + blocks*self.reader.block > self.reader.end:
            raise ValueError('metadata_filesystem_bounds')
        self.reader.end = offset + blocks*self.reader.block
        self.cache = {}
        self.cached_entries = 0

    def node(self, number):
        if not 1 <= number <= self.inodes:
            raise ValueError('metadata_inode_bounds')
        node = self.reader.inode(number)
        kind = struct.unpack_from('<H', node)[0] & 0xf000
        flags = struct.unpack_from('<I', node, 32)[0]
        if flags & (0x10000000 | 0x40000000 | 0x800 | 4):
            raise ValueError('metadata_inode_features_unsupported')
        size = struct.unpack_from('<I', node, 4)[0] | struct.unpack_from('<I', node, 108)[0] << 32
        return node, kind, flags, size

    def payload(self, number, expected_kind, maximum):
        node, kind, flags, size = self.node(number)
        if kind != expected_kind or size > maximum:
            raise ValueError('metadata_type_or_size')
        if kind == 0xa000 and not flags & 0x80000 and size <= 60:
            return node[40:40+size]
        if not flags & 0x80000:
            raise ValueError('metadata_nonextent_payload_unsupported')
        output = bytearray(size)
        for logical, count, physical, uninitialized in self.reader.spans(node[40:100]):
            start = logical*self.reader.block
            length = min(count*self.reader.block, max(0, size-start))
            if length and not uninitialized:
                for n in range(0, length, 1048576):
                    chunk = min(1048576, length-n)
                    output[start+n:start+n+chunk] = self.reader.at(physical*self.reader.block+n, chunk)
        return bytes(output)

    def directory(self, number):
        if number in self.cache:
            return self.cache[number]
        if len(self.cache) >= 128:
            raise ValueError('metadata_directory_cache_bound')
        data = self.payload(number, 0x4000, self.MAX_DIRECTORY)
        if not data or len(data) % self.reader.block:
            raise ValueError('metadata_directory_size')
        entries = {}
        for block in range(0, len(data), self.reader.block):
            pos, end = block, block+self.reader.block
            while pos < end:
                if pos+8 > end:
                    raise ValueError('metadata_directory_header')
                inode, length, name_length, file_type = struct.unpack_from('<IHBB', data, pos)
                if length < 8 or length % 4 or pos+length > end or name_length > length-8:
                    raise ValueError('metadata_directory_record')
                if inode:
                    raw = data[pos+8:pos+8+name_length]
                    if not raw or b'/' in raw or b'\0' in raw:
                        raise ValueError('metadata_directory_name')
                    name = raw.decode('utf-8', errors='strict')
                    if name not in ('.', '..'):
                        if name in entries or inode > self.inodes or file_type > 7:
                            raise ValueError('metadata_directory_binding')
                        entries[name] = (inode, file_type)
                pos += length
        self.cached_entries += len(entries)
        if self.cached_entries > 100000:
            raise ValueError('metadata_entry_bound')
        self.cache[number] = entries
        return entries

    def parts(self, path):
        if not isinstance(path, str) or len(path) > 4096 or any(ord(c) < 32 for c in path):
            raise ValueError('metadata_path')
        result = []
        for part in path.split('/'):
            if part in ('', '.'):
                continue
            if part == '..':
                if not result:
                    raise ValueError('metadata_path_escape')
                result.pop()
            else:
                result.append(part)
        if len(result) > self.MAX_COMPONENTS:
            raise ValueError('metadata_path_depth')
        return result

    def resolve(self, path):
        pending = self.parts(path)
        visited = set()
        links = 0
        number = 2
        resolved = []
        while pending:
            name = pending.pop(0)
            entries = self.directory(number)
            if name not in entries:
                raise FileNotFoundError('metadata_member_missing')
            number, declared = entries[name]
            _, kind, _, size = self.node(number)
            if declared and declared != {0x4000:2, 0x8000:1, 0xa000:7}.get(kind):
                raise ValueError('metadata_directory_type_mismatch')
            if kind == 0xa000:
                links += 1
                state = (number, tuple(resolved), tuple(pending))
                if links > self.MAX_LINKS or state in visited:
                    raise ValueError('metadata_symlink_cycle_or_limit')
                visited.add(state)
                target = self.payload(number, 0xa000, 4096).decode('utf-8', errors='strict')
                if not target or any(ord(c)<32 for c in target):
                    raise ValueError('metadata_symlink_target')
                if target == '/dev/null' and not pending:
                    return {'masked':True, 'path':'dev/null', 'inode':None, 'kind':None, 'size':0}
                combined = target if target.startswith('/') else '/'.join(resolved+[target])
                pending = self.parts(combined+'/'+ '/'.join(pending))
                resolved = []
                number = 2
            else:
                resolved.append(name)
                if pending and kind != 0x4000:
                    raise ValueError('metadata_intermediate_not_directory')
        _, kind, _, size = self.node(number)
        return {'masked':False, 'path':'/'.join(resolved), 'inode':number, 'kind':kind, 'size':size}

    def bind_archive_entry(self, display_path, inode):
        """Bind a possibly sanitized archive name through unique inode metadata.

        Never guess a reverse underscore/backslash mapping. Only directory names
        are inspected here; read_public still enforces both startup namespaces.
        """
        if not isinstance(inode, int) or not 1 <= inode <= self.inodes:
            raise ValueError('metadata_archive_inode')
        parts = self.parts(display_path)
        if not parts:
            raise ValueError('metadata_archive_path')
        parent = self.resolve('/'.join(parts[:-1]))
        if parent['masked'] or parent['kind'] != 0x4000:
            raise ValueError('metadata_archive_parent')
        names = [name for name, (number, kind) in self.directory(parent['inode']).items()
                 if number == inode]
        if len(names) != 1:
            raise ValueError('metadata_archive_binding_ambiguous_or_missing')
        return '/'.join([parent['path'], names[0]]).lstrip('/')

    @staticmethod
    def public_startup(path):
        return bool(re.fullmatch(r'(?:(?:etc|usr/lib|lib)/systemd/(?:system|user)/.+\.(?:service|timer|socket|path|target|slice|mount|automount|scope|conf)|(?:home/[^/]+|root)/\.config/systemd/user/.+\.(?:service|timer|socket|path|target|slice|mount|automount|scope|conf)|etc/profile\.d/[^/]+\.sh|(?:usr/)?lib/init/[^/]+\.sh)', path))

    def read_public(self, path, maximum=1048576):
        if not 0 <= maximum <= 1048576 or not self.public_startup('/'.join(self.parts(path))):
            raise PermissionError('metadata_public_namespace_required')
        member = self.resolve(path)
        if member['masked']:
            return member, None
        if not self.public_startup(member['path']):
            raise PermissionError('metadata_public_target_required')
        return member, self.payload(member['inode'], 0x8000, maximum)
