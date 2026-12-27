from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
def asm_fix(src,ta,fixregs=('x16',)):
    code,_=ks.asm(src,ta)
    code=bytearray(bytes(code))
    for i in md.disasm(bytes(code),ta):
        for r in fixregs:
            if i.mnemonic=='adr' and i.op_str.startswith(r+','):
                off=i.address-ta; imm=-(ta+off); rd=int(r[1:])
                w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|rd)&0xffffffff
                struct.pack_into('<I',code,off,w)
    return bytes(code)
def b_word(pc,tgt):
    return 0x14000000|(((tgt-pc)//4)&0x3ffffff)
def wb(code,off): return struct.unpack_from('<I',code,off)[0]
# ---- hook @ seg+0x14d80: bulk+0x1fb4 entry counter ----
# bulkbase = (return addr x30) & ~0xfff  (blr caller in bulk page 0x2000)
# slots: seg+0x14b80 c1fb4, +0x14b88 c2050, +0x14b90 clogcount, +0x14b98 fd, +0x14ba0 flag/logged
# stolen: sub sp,#0x110 (bulk+0x1fb4) then br bulk+0x1fb8
HA=0x15000
lines=[]
A=lines.append
A('sub sp, sp, #0x40')
A('str x12, [sp]'); A('str x13, [sp, #8]'); A('str x14, [sp, #0x10]')
A('str x30, [sp, #0x18]')
A('adr x12, #0')  # fixed manually below -> segbase
A('mov x13, #0x4b80'); A('movk x13, #1, lsl #16'); A('add x13, x12, x13')
A('ldr x14, [x13]'); A('add x14, x14, #1'); A('str x14, [x13]')
A('ldr x30, [sp, #0x18]'); A('ldr x12, [sp]'); A('ldr x13, [sp, #8]'); A('ldr x14, [sp, #0x10]')
A('add sp, sp, #0x40')
A('sub sp, sp, #0x110')
# br bulk+fb8: bulkbase = x30 & ~fff (x30==bulk+0x1fb4-4? no: hook reached by b from bulk site -> x30 = caller return in bulk, page 0x2000) -> but we clobbered nothing else: x30 intact
A('mov x12, #0xfff'); A('bic x12, x30, x12'); A('mov x13, #0x1fb8'); A('add x12, x12, x13'); A('br x12')
code=asm_fix(chr(10).join(lines),HA,('x12',))
open('build148/diag153/hook153.hex','w').write(code.hex())
print('hook153 len',len(code),'end',hex(HA+len(code)))
for i in md.disasm(code,HA): print('+%x: %s %s'%(i.address,i.mnemonic,i.op_str))
# ---- hook2 @ seg+0x14e40: bulk+0x2050 loop head ----
# At 2050: sp = bulk fn frame. x19=recbuf(sp+a8), w20=idx, x24=base, x5 saved? args: x0 from [sp,90] loaded below. Log: w20,x0(recsrc),[x19] nr,[x19+4] flags,[x19+0x1c] off all as 40B rec to fd slot if count<64.
HB=0x15100
lines=[]; A=lines.append
A('sub sp, sp, #0x80')
A('str x0, [sp]'); A('str x1, [sp, #8]'); A('str x2, [sp, #0x10]'); A('str x3, [sp, #0x18]')
A('str x30, [sp, #0x20]'); A('str x12, [sp, #0x28]'); A('str x13, [sp, #0x30]'); A('str x14, [sp, #0x38]'); A('str x15, [sp, #0x40]'); A('str x16, [sp, #0x48]'); A('str x19, [sp, #0x50]'); A('str x20, [sp, #0x58]')
A('adr x16, #0')
A('mov x12, #0x4b88'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x13, [x12]'); A('add x13, x13, #1'); A('str x13, [x12]')
# c2050 stored in x13; clogcount slot 0x14b90
A('mov x12, #0x4b90'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x14, [x12]'); A('cmp x14, #64'); A('b.hs done')
A('add x14, x14, #1'); A('str x14, [x12]')
A('mov x12, #0x4b98'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x12, [x12]'); A('cmp x12, #0'); A('b.lt done')
# build 40B record at [sp+0x60..]: use sp-relative after pushes? we are at sub80: use [sp,#0x60] no - record area overlap saved regs at 0x60.. use x15 scratch on stack via sp+0x60: add x15,sp,#0x60? we pushed 0x60 bytes of saves (0..0x5f) region 0x60-0x7f free (20 bytes) not enough. Use separate: record at caller sp-0xa0? Simpler: reuse [sp,#0x60] 40B would exceed frame (80). Extend: we allocated 80; saves occupy 0..0x5f; record 0x60..0x87 exceeds. => allocate record in redzone below sp: sub sp by extra? We'll just place record at [sp,#0x... ] using x15 = sp-0x28 (below current sp, 40B) - safe (svc write then restore). BUT bulk fn may have its own redzone? AArch64 no redzone, below sp is free scratch until svc handler - write svc doesn't use user stack. OK.
A('mov x15, sp'); A('sub x15, x15, #0x28')
# w20 idx (x20 live), recbuf x19
A('str x20, [x15]')
A('ldr w0, [x19]'); A('str w0, [x15, #8]')
A('ldr w0, [x19, #4]'); A('str w0, [x15, #0xc]')
A('ldr w0, [x19, #0x1c]'); A('str w0, [x15, #0x10]')
A('ldr w0, [x19, #0x20]'); A('str w0, [x15, #0x14]')
A('ldr x0, [sp, #0x48]')  # placeholder overwritten below
A('str x13, [x15, #0x18]')
A('str x16, [x15, #0x20]')
# fd in x12, buf x15 len 40 write svc (x0=fd first!): reload fd from slot
A('mov x12, #0x4b98'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('ldr x0, [x12]'); A('mov x1, x15'); A('mov x2, #40'); A('mov x8, #0x40'); A('svc #0')
A('done:')
A('ldr x0, [sp]'); A('ldr x1, [sp, #8]'); A('ldr x2, [sp, #0x10]'); A('ldr x3, [sp, #0x18]')
A('ldr x30, [sp, #0x20]'); A('ldr x12, [sp, #0x28]'); A('ldr x13, [sp, #0x30]'); A('ldr x14, [sp, #0x38]'); A('ldr x15, [sp, #0x40]'); A('ldr x16, [sp, #0x48]'); A('ldr x19, [sp, #0x50]'); A('ldr x20, [sp, #0x58]')
A('add sp, sp, #0x80')
# stolen: ldr x0,[sp,#0x90] then br bulk+2054
A('ldr x0, [sp, #0x90]')
A('mov x12, #0xfff'); A('bic x12, x30, x12'); A('mov x13, #0x2054'); A('add x12, x12, x13'); A('br x12')
code2=asm_fix(chr(10).join(lines),HB,('x16',))
open('build148/diag153/hook153b.hex','w').write(code2.hex())
print('hook153b len',len(code2),'end',hex(HB+len(code2)))
for i in md.disasm(code2,HB): print('+%x: %s %s'%(i.address,i.mnemonic,i.op_str))
