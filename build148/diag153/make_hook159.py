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
def mk(HA,tag,slot,stolen):
    lines=[]; A=lines.append
    A('sub sp, sp, #0x60')
    for k,r in enumerate(['x0','x1','x2','x3','x12','x13','x14','x15','x30']): A('str %s, [sp, #%d]'%(r,k*8))
    A('adr x16, #0')
    A('mov x12, #%d'%(slot&0xffff)); A('movk x12, #%d, lsl #16'%((slot>>16)&0xffff)); A('add x12, x16, x12')
    A('ldr x13, [x12]'); A('add x13, x13, #1'); A('str x13, [x12]')
    A('cmp x13, #33'); A('b.hs done')
    A('mov x12, #0x4c50'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
    A('ldr x12, [x12]'); A('cmp x12, #0'); A('b.lt done')
    A('mov x14, sp'); A('sub x14, x14, #0x28')
    A('mov x15, #%d'%tag); A('str x15, [x14]')
    A('str x13, [x14, #8]')
    A('ldr x12, [sp, #0x40]'); A('str x12, [x14, #0x10]')
    A('ldr x12, [sp]'); A('str x12, [x14, #0x18]')
    A('ldr x12, [sp, #8]'); A('str x12, [x14, #0x20]')
    A('mov x12, #0x4c50'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
    A('ldr x0, [x12]'); A('mov x1, x14'); A('mov x2, #40'); A('mov x8, #0x40'); A('svc #0')
    A('done:')
    A('ldr x0, [sp]'); A('ldr x1, [sp, #8]'); A('ldr x2, [sp, #0x10]'); A('ldr x3, [sp, #0x18]')
    A('ldr x12, [sp, #0x20]'); A('ldr x13, [sp, #0x28]'); A('ldr x14, [sp, #0x30]'); A('ldr x15, [sp, #0x38]'); A('ldr x30, [sp, #0x40]')
    A('add sp, sp, #0x60')
    for l in stolen: A(l)
    A('ret')
    return asm_fix(chr(10).join(lines),HA)
# J @15e00: bulk+0x287c stolen: ldr x20,[x20,#0xe58] -> runtime-compute: x20 currently = GOT page ptr? At 287c x20 = adrp #0x18000 value (page). ldr x20,[x20,#0xe58] loads slot. Emulate: ldr x20,[x20,#0xe58]
J=mk(0x15e00,0x287c,0x14c40,['ldr x20, [x20, #0xe58]'])
open('build148/diag153/hook159j.hex','w').write(J.hex()); print('J len',len(J),hex(0x15e00+len(J)))
# K @15f00: bulk+0x2894 stolen: ldp x19,x20,[sp]
K=mk(0x15f00,0x2894,0x14c48,['ldp x19, x20, [sp]'])
open('build148/diag153/hook159k.hex','w').write(K.hex()); print('K len',len(K),hex(0x15f00+len(K)))
