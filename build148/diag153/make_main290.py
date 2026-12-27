from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
def asm_fix(src,ta):
    code,_=ks.asm(src,ta); code=bytearray(bytes(code))
    for i in md.disasm(bytes(code),ta):
        if i.mnemonic=='adr' and i.op_str.startswith('x16'):
            off=i.address-ta; imm=-(ta+off); w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|16)&0xffffffff; struct.pack_into('<I',code,off,w)
    return bytes(code)
def b_word(pc,tgt): return 0x14000000|(((tgt-pc)//4)&0x3ffffff)
TA=0x14cf0
lines=[]
A=lines.append
A('sub sp, sp, #0x60')
regs=['x0','x1','x2','x3','x4','x5','x6','x29','x30']
for k,r in enumerate(regs): A('str %s, [sp, #%d]'%(r,k*8))
A('adr x16, #0'); A('str x16, [sp, #0x48]')
# bulkbase from x2 (blr arg base) page-align
A('mov x12, #0xfff'); A('ldr x11, [sp, #0x10]'); A('bic x11, x11, x12')
# patch site helper inline for offset X -> seg hook H: x13 = x11+X; x12 = H - (x11+X)>>2 masked 26b; x14=0x14000000|imm
def patch(off,hook_slot,bl=1):
    A('mov x13, x11'); A('mov x12, #%d'%off); A('add x13, x13, x12')
    A('mov x10, #%d'%(hook_slot&0xffff)); A('movk x10, #%d'%((hook_slot>>16)&0xffff)+', lsl #16'); A('add x10, x16, x10')
    A('sub x12, x10, x13'); A('lsr x12, x12, #2')
    A('mov x15, #0xffff'); A('movk x15, #0x3ff, lsl #16'); A('and x15, x12, x15')
    A('mov x14, #0x94000000' if bl else 'mov x14, #0x14000000'); A('orr x12, x14, x15'); A('str w12, [x13]')
    A('dc cvau, x13'); A('dsb ish'); A('ic ivau, x13')
# v231 RET patch bulk+0x5c10 munmap wrapper
A('mov x13, x11'); A('mov x12, #0x5c10'); A('add x13, x13, x12')
A('mov x14, #0x0000'); A('movk x14, #0x5280, lsl #16'); A('str w14, [x13]')
A('mov x13, x11'); A('mov x12, #0x5c14'); A('add x13, x13, x12')
A('mov x14, #0x03c0'); A('movk x14, #0xd65f, lsl #16'); A('str w14, [x13]')
A('dc cvau, x13'); A('dsb ish'); A('ic ivau, x13')
patch(0x20fc,0x15e00,bl=0)
patch(0x2214,0x15400,bl=0)
A('mov x14, #0x201f'); A('movk x14, #0xd503, lsl #16'); A('str w14, [x13]')
A('dc cvau, x13'); A('dsb ish'); A('ic ivau, x13')
# memset hook patch (as 152): site bulk+0x5b88 -> stub 0x149a0, slot store stub expects real ptr at seg+0x14980
patch(0x5c58,0x149a0,bl=0)
patch(0x225c,0x15600,bl=0)
patch(0x20b8,0x15700,bl=0)
patch(0x20d8,0x15800,bl=0)
A('mov x13, x11'); A('mov x12, #0x2130'); A('add x13, x13, x12'); A('mov x14, #0x0000'); A('movk x14, #0xd503, lsl #16'); A('str w14, [x13]'); A('dc cvau, x13'); A('dsb ish'); A('ic ivau, x13')
patch(0x20ec,0x15c00,bl=0)
# store bulkbase x11 -> seg+0x15100
A('mov x12, #0x5200'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('str x11, [x12]')
# seg memset entry seg+0xb5d4 -> stub2 0x14b90 (seg-relative B)
A('mov x13, x16'); A('mov x12, #0xb5d4'); A('add x13, x13, x12')
A('mov x10, #0x4cb0'); A('movk x10, #1, lsl #16'); A('add x10, x16, x10')
A('sub x12, x10, x13'); A('lsr x12, x12, #2')
A('mov x15, #0xffff'); A('movk x15, #0x3ff, lsl #16'); A('and x15, x12, x15')
A('mov x14, #0x14000000'); A('orr x12, x14, x15'); A('str w12, [x13]')
A('dc cvau, x13'); A('dsb ish'); A('ic ivau, x13')
A('mov x12, #0x4980'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('mov x13, x11'); A('mov x10, #0x5c5c'); A('add x13, x13, x10'); A('str x13, [x12]')
A('mov x12, #0x4ca8'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('mov x13, x16'); A('mov x10, #0xb5d8'); A('add x13, x13, x10'); A('str x13, [x12]')
# counters zero: slots 14b80,14b88,14b90 = 0
for slot in (0x14c50,0x14c58,0x14c60,0x14c68,0x14c70,0x14c78,0x14c80,0x14c88,0x14c90,0x14c98):
    A('mov x12, #%d'%(slot&0xffff)); A('movk x12, #%d'%((slot>>16)&0xffff)+', lsl #16'); A('add x12, x16, x12'); A('str xzr, [x12]')
# open /data/data/com.aniplex.kirarafantasia/cache/mslog153.bin O_WRONLY|O_CREAT|O_TRUNC=0x241 mode 0644
A('adr x1, #0x200')  # placeholder fixed below by hand patch: imm = PATH-(TA+off)
A('mov x0, #-100'); A('mov x2, #0x241'); A('mov x3, #0x1a4'); A('mov x8, #0x38'); A('svc #0')
A('mov x12, #0x4ca0'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('str x0, [x12]')
# flips (v152)
A('mov x0, x16'); A('mov x1, #0x4000'); A('movk x1, #1, lsl #16'); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
A('add x0, x16, #4, lsl #12'); A('mov x1, #0x5000'); A('mov x2, #5'); A('mov x8, #0xe2'); A('svc #0')
A('mov x8, #0x9000'); A('movk x8, #1, lsl #16'); A('add x0, x16, x8'); A('mov x1, #0xd000'); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
for k,r in enumerate(regs): A('ldr %s, [sp, #%d]'%(r,k*8))
A('blr x6')
A('str x0, [sp, #0x50]'); A('ldr x30, [sp, #0x40]'); A('ldr x16, [sp, #0x48]')
A('mov x0, x16'); A('mov x1, #0x6000'); A('movk x1, #2, lsl #16'); A('mov x2, #7'); A('mov x8, #0xe2'); A('svc #0')
A('ldr x0, [sp, #0x50]'); A('mov w0, #0'); A('ldr x29, [sp, #0x38]'); A('add sp, sp, #0x60'); A('b #0xc40')
code=bytearray(asm_fix(chr(10).join(lines),TA))
# hand-fix adr x1 path: find insn 'adr x1, #0x200' -> imm = PATH_TA - (TA+off); PATH_TA computed after length known: path at aligned end
path=b'/data/data/com.aniplex.kirarafantasia/cache/mslog153.bin\x00'
path_off=((TA+len(code)+15)&~15)-TA
code+=b'\x00'*(path_off-len(code))
code+=path
print('main153 code',len(code)-len(path),'path_off',hex(path_off),'end',hex(TA+len(code)))
_done=False
for i in md.disasm(bytes(code),TA):
    if not _done and i.mnemonic=='adr' and i.op_str.startswith('x1,'):
        off=i.address-TA; imm=(TA+path_off)-(TA+off)
        w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|1)&0xffffffff
        struct.pack_into('<I',code,off,w); _done=True; print('adr x1 fixed imm',imm,'off',hex(off))
open('build148/diag153/tramp290main.hex','w').write(bytes(code).hex())
for i in md.disasm(bytes(code),TA):
    if i.address>TA+len(code)-len(path)-40: print('+%x: %s %s'%(i.address,i.mnemonic,i.op_str))
