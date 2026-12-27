import struct
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
CAVE=0x3c4104
assert il[CAVE:CAVE+0x200]==b'\x00'*0x200
# Cave called from 0xa61094 (blr point). Frame: sp = entry-0x14c0; hdr=[sp+0x1490] (zeroed by now), segbase=[sp+0x14a8], alloc=[sp+0x14a0], entryPtr=[sp+0x1498]
# Split mprotect plan:
#  read segbase x9, alloc x10
#  len_rounded = (alloc+0xfff)&~0xfff
#  compute data page: we know fault data offset on emulator was seg+0x253b0 (page 0x25000). On device original fault seg-off unknown (assumed 0x36a160 is bogus). General approach: RX whole range first, then RW the LAST page? Data at end? Emulator: data page 0x25000 of alloc 0x253f0 -> last page! alloc=0x253f0 rounded=0x26000, data page=0x25000=last page. Likely data is at end (segment tail). Strategy: mprotect(segbase, len-0x1000, RX=5); mprotect(segbase+len-0x1000, 0x1000, RW=3). If code extends into last page, fetch fault there would tell.
# Also handle decoy (alloc=0): skip mprotects, just blr (x8 may be 0/mapped? decoy entry was... blr x8 with x8 from [sp+0x1498]; orig code checks flag at 0xa61064: if flag==0 jump to 0xa610a8 skipping blr. Our cave replaces blr at 0xa61094 which is only reached when flag!=0. So entryPtr valid.)
asm="""
sub sp, sp, #0x80
str x0, [sp, #0x00]
str x1, [sp, #0x08]
str x2, [sp, #0x10]
str x3, [sp, #0x18]
str x4, [sp, #0x20]
str x5, [sp, #0x28]
str x6, [sp, #0x30]
str x7, [sp, #0x38]
str x8, [sp, #0x40]
ldr x9, [sp, #0x80+0x14a8]
ldr x10, [sp, #0x80+0x14a0]
cbz x10, do_blr
add x11, x10, #0xfff
mov x12, #0xfff
bic x11, x11, x12
sub x13, x11, #0x1000
cbz x13, do_blr
mov x1, x9
mov x2, x13
mov x3, #5
mov x0, #226
mov x4, #0
mov x5, #0
mov x6, #0
bl 0xa65254
add x1, x9, x13
mov x2, #0x1000
mov x3, #3
mov x0, #226
mov x4, #0
mov x5, #0
mov x6, #0
bl 0xa65254
do_blr:
ldr x0, [sp, #0x00]
ldr x1, [sp, #0x08]
ldr x2, [sp, #0x10]
ldr x3, [sp, #0x18]
ldr x4, [sp, #0x20]
ldr x5, [sp, #0x28]
ldr x6, [sp, #0x30]
ldr x7, [sp, #0x38]
ldr x8, [sp, #0x40]
add sp, sp, #0x80
blr x8
b 0xa61098
"""
code,_=ks.asm(asm,CAVE)
il[CAVE:CAVE+len(code)]=bytes(code)
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
open('kf14fix/libil2cpp_v7.so','wb').write(il)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for i in md.disasm(bytes(code),CAVE): print(hex(i.address),i.mnemonic,i.op_str)
print('v7 ok')
