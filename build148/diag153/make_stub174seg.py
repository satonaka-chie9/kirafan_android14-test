from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN); md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
STUB2=0x14b90
lines=[]; A=lines.append
A('mov x12, #0x10000')
A('cmp x2, x12')
A('b.hs skip2')
A('adr x12, #0')
A('mov x13, #0xb5d8')
A('add x12, x12, x13')
A('sub sp, sp, #0x60')
A('br x12')
A('skip2:')
A('ret')
code,_=ks.asm(chr(10).join(lines),STUB2); code=bytearray(bytes(code))
for i in md.disasm(bytes(code),STUB2):
    if i.mnemonic=='adr' and i.op_str.startswith('x12'):
        off=i.address-STUB2; imm=-(STUB2+off); w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|12)&0xffffffff; struct.pack_into('<I',code,off,w)
code=bytes(code)
for i in md.disasm(code,STUB2): print('+%x: %s %s'%(i.address,i.mnemonic,i.op_str))
open('build148/diag153/stub174seg.hex','w').write(code.hex())
print('stub174seg len',len(code),'end',hex(STUB2+len(code)))
