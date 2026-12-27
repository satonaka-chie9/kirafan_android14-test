from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN); md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
def asm_fix(src,ta):
    code,_=ks.asm(src,ta); code=bytearray(bytes(code))
    for i in md.disasm(bytes(code),ta):
        if i.mnemonic=='adr' and i.op_str.startswith('x16'):
            off=i.address-ta; imm=-(ta+off); w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|16)&0xffffffff; struct.pack_into('<I',code,off,w)
    return bytes(code)
HA=0x15600
lines=[]; A=lines.append
A('sub sp, sp, #0x80')
for k,r in enumerate(['x0','x1','x2','x3','x5','x12','x13','x14','x30']): A('str %s, [sp, #%d]'%(r,k*8))
# [sp+0x48]=x30 saved (k=8 -> 0x40? enumerate: x0 0,x1 8,x2 16,x3 24,x5 32,x12 40,x13 48,x14 56,x30 64=0x40)
A('adr x16, #0')
A('mov x12, #0x4c00'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x13, [x12]'); A('add x13, x13, #1'); A('str x13, [x12]')
A('cmp x13, #65'); A('b.hs done')
A('mov x12, #0x4c50'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x12, [x12]'); A('cmp x12, #0'); A('b.lt done')
A('mov x14, sp'); A('sub x14, x14, #0x28')
A('str x13, [x14]')
A('ldr x12, [sp]'); A('str x12, [x14, #8]')
A('ldr x12, [sp, #8]'); A('str x12, [x14, #0x10]')
A('ldr x12, [sp, #0x10]'); A('str x12, [x14, #0x18]')
A('ldr x12, [sp, #0x18]'); A('str x12, [x14, #0x20]')
A('mov x12, #0x4c50'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x0, [x12]'); A('mov x1, x14'); A('mov x2, #40'); A('mov x8, #0x40'); A('svc #0')
A('done:')
A('ldr x0, [sp]'); A('ldr x1, [sp, #8]'); A('ldr x2, [sp, #0x10]'); A('ldr x3, [sp, #0x18]'); A('ldr x5, [sp, #0x20]')
A('ldr x12, [sp, #0x28]'); A('ldr x13, [sp, #0x30]'); A('ldr x14, [sp, #0x38]'); A('ldr x30, [sp, #0x40]')
A('add sp, sp, #0x80')
A('sub sp, sp, #0x110')
A('ret')
code=asm_fix(chr(10).join(lines),HA)
open('build148/diag153/hook155.hex','w').write(code.hex())
print('hook155 len',len(code),'end',hex(HA+len(code)))
