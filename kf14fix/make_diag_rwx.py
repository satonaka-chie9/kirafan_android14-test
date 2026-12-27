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
adrp x11, 0x2c19000
str x9, [x11, #0x00]
str x10, [x11, #0x08]
add x12, x10, #0xfff
mov x13, #0xfff
bic x12, x12, x13
str x12, [x11, #0x10]
mov x1, x9
mov x2, x12
mov x3, #7
mov x0, #226
mov x4, #0
mov x5, #0
mov x6, #0
bl 0xa65254
str x0, [x11, #0x18]
hang:
b hang
"""
code,_=ks.asm(asm,CAVE)
il[CAVE:CAVE+len(code)]=bytes(code)
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
open('kf14fix/libil2cpp_diag_rwx.so','wb').write(il)
print('diag rwx ok')
