from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
import struct
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN); md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
STUB=0x149a0; SPLIT=0x1a000
lo=SPLIT&0xffff; hi=(SPLIT>>16)&0xffff
tail_len=0x38000
lines=[]; A=lines.append
A('sub sp, sp, #0x80')
A('str x0, [sp]'); A('str x1, [sp, #8]'); A('str x2, [sp, #0x10]'); A('str x30, [sp, #0x18]')
A('adr x16, #0'); A('str x16, [sp, #0x20]')
A('cmp x0, x16'); A('b.lo pass')
A('mov x12, #0x6000'); A('movk x12, #2, lsl #16'); A('add x12, x16, x12')
A('cmp x0, x12'); A('b.hs pass')
A('cbnz x1, skip')
A('mov x12, #0xb8c'); A('and x13, x30, #0xfff'); A('cmp x13, x12'); A('b.ne skip')
# v179 log gate-pass / fatal entries: record {tag=0x179, n, x0,x1,x2,x30} if counter<64
A('mov x12, #0x4c10'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x13, [x12]'); A('cmp x13, #64'); A('b.hs nolog')
A('add x13, x13, #1'); A('str x13, [x12]')
A('mov x12, #0x4c68'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x14, [x12]')
A('mov x15, #0x179'); A('str x15, [sp, #0x60]'); A('str x0, [sp, #0x68]'); A('str x1, [sp, #0x70]'); A('str x2, [sp, #0x78]'); A('str x30, [sp, #0x80]')
A('mov x0, x14'); A('add x1, sp, #0x60'); A('mov x2, #8'); A('movk x2, #5, lsl #16'); A('mov x8, #0x40'); A('svc #0')
A('nolog:')
A('b skip')  # v180: fatal-triple matched -> skip write entirely
A('mov x9, x0'); A('mov x10, x1'); A('mov x11, x2')
A('str x9, [sp, #0x28]'); A('str x10, [sp, #0x30]'); A('str x11, [sp, #0x38]')
# flip RW: 0..0x14000 prot3 len0x14000; 0x16000.. prot3 len tail
A('mov x0, x16'); A('mov x1, #0x4000'); A('movk x1, #1, lsl #16'); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
A('mov x8, #%d'%lo); A('movk x8, #%d, lsl #16'%hi); A('add x0, x16, x8')
A('mov x1, #%d'%(tail_len&0xffff)); A('movk x1, #%d, lsl #16'%((tail_len>>16)&0xffff)); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
# RX pages 14000..16000 remain RX (unchanged)
# part1: 0..0x14000
A('mov x12, #0x4000'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12')
A('cmp x9, x12'); A('b.hs part2')
A('add x13, x9, x11'); A('cmp x13, x12'); A('b.ls do1'); A('mov x13, x12')
A('do1:'); A('sub x2, x13, x9'); A('cbz x2, part2')
A('mov x0, x9'); A('mov x1, x10'); A('sub sp, sp, #0x60')
A('mov x12, #0x4980'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]'); A('blr x12'); A('add sp, sp, #0x60')
A('part2:')
A('ldr x9, [sp, #0x28]'); A('ldr x10, [sp, #0x30]'); A('ldr x11, [sp, #0x38]')
A('mov x12, #%d'%lo); A('movk x12, #%d, lsl #16'%hi); A('add x12, x16, x12')
A('mov x13, x9'); A('cmp x13, x12'); A('b.hs p2chk'); A('mov x13, x12')
A('p2chk:'); A('add x14, x9, x11'); A('mov x15, #0x2000'); A('movk x15, #5, lsl #16'); A('add x15, x16, x15'); A('cmp x13, x15'); A('b.hs flipback'); A('cmp x14, x15'); A('b.ls p2ok'); A('mov x14, x15')
A('p2ok:'); A('cmp x13, x14'); A('b.hs flipback')
A('sub x2, x14, x13'); A('mov x0, x13'); A('mov x1, x10'); A('sub sp, sp, #0x60')
A('mov x12, #0x4980'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]'); A('blr x12'); A('add sp, sp, #0x60')
A('flipback:')
A('mov x0, x16'); A('mov x1, #0x4000'); A('movk x1, #1, lsl #16'); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
A('add x0, x16, #4, lsl #12'); A('mov x1, #0x2000'); A('mov x2, #5'); A('mov x8, #0xe2'); A('svc #0')
A('mov x8, #%d'%lo); A('movk x8, #%d, lsl #16'%hi); A('add x0, x16, x8')
A('mov x1, #%d'%(tail_len&0xffff)); A('movk x1, #%d, lsl #16'%((tail_len>>16)&0xffff)); A('mov x2, #3'); A('mov x8, #0xe2'); A('svc #0')
A('ldr x0, [sp]'); A('ldr x30, [sp, #0x18]'); A('ldr x16, [sp, #0x20]'); A('add sp, sp, #0x80'); A('ret')
A('skip:')
A('ldr x0, [sp]'); A('ldr x30, [sp, #0x18]'); A('ldr x16, [sp, #0x20]'); A('add sp, sp, #0x80'); A('ret')
A('pass:')
A('ldr x0, [sp]'); A('ldr x1, [sp, #8]'); A('ldr x2, [sp, #0x10]'); A('ldr x30, [sp, #0x18]'); A('ldr x16, [sp, #0x20]'); A('add sp, sp, #0x80')
A('mov x12, #0x4980'); A('movk x12, #1, lsl #16'); A('add x12, x16, x12'); A('ldr x12, [x12]'); A('sub sp, sp, #0x60'); A('br x12')
code,_=ks.asm(chr(10).join(lines),STUB); code=bytearray(bytes(code))
for i in md.disasm(bytes(code),STUB):
    if i.mnemonic=='adr' and i.op_str.startswith('x16'):
        off=i.address-STUB; imm=-(STUB+off); w=(0x10000000|((imm&3)<<29)|(((imm>>2)&0x7ffff)<<5)|16)&0xffffffff; struct.pack_into('<I',code,off,w)
code=bytes(code)
open('build148/diag153/tramp180stub.hex','w').write(code.hex())
print('stub160 len',len(code),'end',hex(STUB+len(code)))
