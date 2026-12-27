import struct
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
DUMP_VA=0x2c19000
CAVE=0x3c4104
asm="""
sub sp, sp, #0x60
str x0, [sp, #0x00]
str x1, [sp, #0x08]
str x2, [sp, #0x10]
str x3, [sp, #0x18]
str x4, [sp, #0x20]
str x5, [sp, #0x28]
str x6, [sp, #0x30]
str x7, [sp, #0x38]
str x8, [sp, #0x40]
ldr x10, [sp, #0x60+0x1490]
ldrsw x11, [x10, #0xc]
cbnz x11, real
b hang
real:
adrp x9, 0x2c19000
ldr x11, [sp, #0x60+0x14a8]
str x11, [x9, #0x00]
ldr x11, [sp, #0x60+0x14a0]
str x11, [x9, #0x08]
ldrsw x11, [x10, #0x00]
str x11, [x9, #0x10]
ldrsw x11, [x10, #0x04]
str x11, [x9, #0x18]
ldrsw x11, [x10, #0x08]
str x11, [x9, #0x20]
ldrsw x11, [x10, #0x0c]
str x11, [x9, #0x28]
ldrsw x11, [x10, #0x10]
str x11, [x9, #0x30]
ldrsw x11, [x10, #0x14]
str x11, [x9, #0x38]
ldrsw x11, [x10, #0x18]
str x11, [x9, #0x40]
ldrsw x11, [x10, #0x1c]
str x11, [x9, #0x48]
ldrsw x11, [x10, #0x20]
str x11, [x9, #0x50]
ldrsw x11, [x10, #0x24]
str x11, [x9, #0x58]
ldrsw x11, [x10, #0x28]
str x11, [x9, #0x60]
ldrsw x11, [x10, #0x2c]
str x11, [x9, #0x68]
hang:
b hang
"""
code,_=ks.asm(asm, CAVE)
il[CAVE:CAVE+len(code)]=bytes(code)
il[0xa61094:0xa61094+4]=bytes(code[:0])  # placeholder overwritten below
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
open('kf14fix/libil2cpp_diag.so','wb').write(il)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for i in md.disasm(bytes(code),CAVE): print(hex(i.address),i.mnemonic,i.op_str)
