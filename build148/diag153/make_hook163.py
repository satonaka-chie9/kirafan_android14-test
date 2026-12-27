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
    A('ldr x12, [sp]'); A('str x12, [x14, #0x10]')
    A('ldr x12, [sp, #8]'); A('str x12, [x14, #0x18]')
    A('ldr x12, [sp, #0x10]'); A('str x12, [x14, #0x20]')
    A('mov x12, #0x4c50'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
    A('ldr x0, [x12]'); A('mov x1, x14'); A('mov x2, #40'); A('mov x8, #0x40'); A('svc #0')
    A('done:')
    A('ldr x0, [sp]'); A('ldr x1, [sp, #8]'); A('ldr x2, [sp, #0x10]'); A('ldr x3, [sp, #0x18]')
    A('ldr x12, [sp, #0x20]'); A('ldr x13, [sp, #0x28]'); A('ldr x14, [sp, #0x30]'); A('ldr x15, [sp, #0x38]'); A('ldr x30, [sp, #0x40]')
    A('add sp, sp, #0x60')
    for l in stolen: A(l)
    A('ret')
    return asm_fix(chr(10).join(lines),HA)
# L @16000 bulk+0x2050 stolen ldr x0,[sp,90]
L=mk(0x16000,0x2050,0x14c58,['ldr x0, [sp, #0x90]']); open('build148/diag153/hook163l.hex','w').write(L.hex()); print('L',len(L),hex(0x16000+len(L)))
# M @16100 bulk+0x20fc stolen blr x1 -> br to x1 runtime (x1 = target ptr set before site; BL hook: x30=bulk+2100; tail br x1 keeps x30 ✓; x1 intact after hook restore ✓) stolen: ['br x1'] then mk adds ret (dead after br) fine
M=mk(0x16100,0x20fc,0x14c60,['br x1']); open('build148/diag153/hook163m.hex','w').write(M.hex()); print('M',len(M),hex(0x16100+len(M)))
# N @16200 bulk+0x2130 stolen blr x6 -> br x6
N=mk(0x16200,0x2130,0x14c68,['br x6']); open('build148/diag153/hook163n.hex','w').write(N.hex()); print('N',len(N),hex(0x16200+len(N)))
# P @16300 bulk+0x214c stolen bl #5b10 -> compute bulk+5b10 from x30 (x30=bulk+2150, page 2000, +0x3b10)
P=mk(0x16300,0x214c,0x14c70,['mov x12, #0xfff','bic x12, x30, x12','mov x13, #0x3b10','add x12, x12, x13','br x12']); open('build148/diag153/hook163p.hex','w').write(P.hex()); print('P',len(P),hex(0x16300+len(P)))
# Q @16400 bulk+0x2214 stolen mov x19,x21
Q=mk(0x16400,0x2214,0x14c78,['mov x19, x21']); open('build148/diag153/hook163q.hex','w').write(Q.hex()); print('Q',len(Q),hex(0x16400+len(Q)))
