from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN); md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
STUB=0x149a0
lines=[]; A=lines.append
A('sub sp, sp, #0x80')
A('str x0, [sp]'); A('str x1, [sp, #8]'); A('str x2, [sp, #0x10]'); A('str x30, [sp, #0x18]')
A('adr x16, #0'); A('str x16, [sp, #0x20]')
A('mov x9, x0'); A('mov x10, x1'); A('mov x11, x2')
A('str x9, [sp, #0x28]'); A('str x10, [sp, #0x30]'); A('str x11, [sp, #0x38]')
# rx range [seg+0x4000, seg+0x9000)
A('mov x12, #0x4000'); A('add x13, x16, x12')
A('mov x12, #0x9000'); A('add x14, x16, x12')
A('str x13, [sp, #0x40]')
A('cbz x11, passx')
A('add x15, x9, x11')
A('cmp x9, x14'); A('b.hs passx')
A('cmp x15, x13'); A('b.ls passx')
A('cmp x9, x16'); A('b.lo passx')
A('mov x12, #0x10000'); A('cmp x11, x12'); A('b.hs skipret')
# intersect: flip RX pages to RW
A('ldr x0, [sp, #0x40]'); A('mov x1, #0x5000'); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
A('ldr x9, [sp, #0x28]'); A('ldr x10, [sp, #0x30]'); A('ldr x11, [sp, #0x38]')
# pick real memset by caller origin x30
A('ldr x12, [sp, #0x18]'); A('cmp x12, x16'); A('b.lo bulkcall')
A('mov x13, #0x6000'); A('movk x13, #2, lsl #16'); A('add x13, x16, x13'); A('cmp x12, x13'); A('b.hs bulkcall')
A('mov x12, #0x4c58'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]'); A('b callreal')
A('bulkcall:')
A('mov x12, #0x4980'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]')
A('callreal:')
A('mov x0, x9'); A('mov x1, x10'); A('mov x2, x11')
A('sub sp, sp, #0x60'); A('blr x12'); A('add sp, sp, #0x60')
# flipback RX
A('ldr x0, [sp, #0x40]'); A('mov x1, #0x5000'); A('mov x2, #5'); A('mov x8, #0xe2'); A('svc #0')
A('ldr x0, [sp, #0x28]'); A('ldr x30, [sp, #0x18]'); A('ldr x16, [sp, #0x20]'); A('add sp, sp, #0x80'); A('ret')
A('skipret:')
A('ldr x0, [sp, #0x28]'); A('ldr x30, [sp, #0x18]'); A('ldr x16, [sp, #0x20]'); A('add sp, sp, #0x80'); A('ret')
A('passx:')
A('ldr x0, [sp]'); A('ldr x1, [sp, #8]'); A('ldr x2, [sp, #0x10]'); A('ldr x30, [sp, #0x18]')
A('cmp x30, x16'); A('b.lo pbulk')
A('mov x12, #0x6000'); A('movk x12, #2, lsl #16'); A('add x12, x16, x12'); A('cmp x30, x12'); A('b.hs pbulk')
A('mov x12, #0x4c58'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]'); A('sub sp, sp, #0x60'); A('br x12')
A('pbulk:')
A('mov x12, #0x4980'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]'); A('sub sp, sp, #0x60'); A('br x12')
code,_=ks.asm(chr(10).join(lines),STUB); code=bytearray(bytes(code))
for i in md.disasm(bytes(code),STUB):
    if i.mnemonic=='adr' and i.op_str.startswith('x16'):
        off=i.address-STUB; imm=-(STUB+off); w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|16)&0xffffffff; struct.pack_into('<I',code,off,w)
code=bytes(code)
open('build148/diag153/tramp173stub.hex','w').write(code.hex())
print('stub173 len',len(code),'end',hex(STUB+len(code)),'budget_end_ok',STUB+len(code)<=0x14c00)
