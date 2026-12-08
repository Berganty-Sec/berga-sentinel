"""Bounded ext4 regular-file extent reads. No mount, journal or filesystem writes.

7-Zip provides allowlisted path/inode metadata; verify size and optionally compare
bytes with the independent archive reader before using the faster inode path.
"""
import struct

class ExtReader:
    def __init__(self,file,offset):
        self.f=file;self.offset=offset;file.seek(0,2);self.end=file.tell()
        s=self.at(1024,1024)
        if struct.unpack_from('<H',s,56)[0]!=0xef53:raise ValueError('ext4_magic')
        self.block=1024<<struct.unpack_from('<I',s,24)[0]
        self.ipg=struct.unpack_from('<I',s,40)[0];self.inode_size=struct.unpack_from('<H',s,88)[0]
        self.desc_size=max(32,struct.unpack_from('<H',s,254)[0])
        if self.block not in (1024,2048,4096,8192,16384,32768,65536) or not self.ipg or self.inode_size<128 or self.inode_size>self.block or self.desc_size not in (32,64):raise ValueError('ext4_layout_unsupported')
        self.gdt=2*self.block if self.block==1024 else self.block
    def at(self,relative,size):
        if relative<0 or size<0 or size>1048576 or self.offset+relative+size>self.end:raise ValueError('ext4_read_bounds')
        self.f.seek(self.offset+relative);data=self.f.read(size)
        if len(data)!=size:raise ValueError('ext4_truncated')
        return data
    def inode(self,number):
        if number<1:raise ValueError('ext4_inode')
        group,index=divmod(number-1,self.ipg);desc=self.at(self.gdt+group*self.desc_size,self.desc_size)
        table=struct.unpack_from('<I',desc,8)[0]
        if self.desc_size==64:table|=struct.unpack_from('<I',desc,40)[0]<<32
        return self.at(table*self.block+index*self.inode_size,self.inode_size)
    def spans(self,data,depth=None,seen=None):
        seen=set() if seen is None else seen
        if len(data)<12:raise ValueError('ext4_extent_header')
        magic,entries,maximum,level=struct.unpack_from('<HHHH',data)
        if magic!=0xf30a or level>5 or entries>maximum or 12+entries*12>len(data) or depth is not None and level!=depth:raise ValueError('ext4_extent_tree')
        spans=[]
        for i in range(entries):
            pos=12+i*12;logical=struct.unpack_from('<I',data,pos)[0]
            if level:
                low,high=struct.unpack_from('<IH',data,pos+4);child=low|(high<<32)
                if child in seen:raise ValueError('ext4_extent_cycle')
                seen.add(child);spans.extend(self.spans(self.at(child*self.block,self.block),level-1,seen))
            else:
                length,high,low=struct.unpack_from('<HHI',data,pos+4)
                uninit=length>32768;length=length-32768 if uninit else length
                if not length:raise ValueError('ext4_extent_empty')
                spans.append((logical,length,(high<<32)|low,uninit))
        if any(spans[i][0]+spans[i][1]>spans[i+1][0] for i in range(len(spans)-1)):raise ValueError('ext4_extent_overlap')
        return spans
    def read(self,number,expected,maximum):
        node=self.inode(number);mode=struct.unpack_from('<H',node)[0];flags=struct.unpack_from('<I',node,32)[0]
        if mode&0xf000!=0x8000 or flags&0x10000004 or not flags&0x80000:raise ValueError('ext4_file_features_unsupported')
        size=struct.unpack_from('<I',node,4)[0]|struct.unpack_from('<I',node,108)[0]<<32
        if size!=expected or size>maximum:raise ValueError('ext4_file_size')
        output=bytearray(size)
        for logical,count,physical,uninit in self.spans(node[40:100]):
            start=logical*self.block;length=min(count*self.block,max(0,size-start))
            if length and not uninit:
                for n in range(0,length,1048576):output[start+n:start+min(length,n+1048576)]=self.at(physical*self.block+n,min(1048576,length-n))
        return bytes(output)
