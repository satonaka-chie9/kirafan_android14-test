import struct
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
CAVE=0x3c4104
assert il[CAVE:CAVE+0x200]==b'\x00'*0x200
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
str x30, [sp, #0x48]
ldr x9, [sp, #0x80+0x14a8]
ldr x10, [sp, #0x80+0x14a0]
cbz x10, do_blr
add x11, x10, #0xfff
mov x12, #0xfff
bic x11, x11, x12
sub x13, x11, #0x2000
cbz x13, firstpage_only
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
firstpage_only:
mov x1, x9
mov x2, x11
mov x3, #7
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
ldr x30, [sp, #0x48]
add sp, sp, #0x80
hang18:
b hang18
blr x8
b 0xa61098
"""
code,_=ks.asm(asm,CAVE)
il[CAVE:CAVE+len(code)]=bytes(code)
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
open('kf14fix/libil2cpp_v18diag.so','wb').write(il)
print('v9 ok len',len(code))
