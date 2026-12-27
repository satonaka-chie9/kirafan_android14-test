import struct
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
ks=Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
CAVE=0x3c4104
assert il[CAVE:CAVE+0x600]==b'\x00'*0x600, 'cave not zero'
asm="""
sub sp, sp, #0x100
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
ldr x9, [sp, #0x100+0x14a8]
ldr x10, [sp, #0x100+0x14a0]
cbz x10, no_mprot
add x11, x10, #0xfff
mov x12, #0xfff
bic x11, x11, x12
sub x13, x11, #0x1000
cbz x13, do_last
mov x1, x9
mov x2, x13
mov x3, #5
mov x0, #226
mov x4, #0
mov x5, #0
mov x6, #0
bl 0xa65254
do_last:
add x1, x9, x13
mov x2, #0x1000
mov x3, #3
mov x0, #226
mov x4, #0
mov x5, #0
mov x6, #0
bl 0xa65254
no_mprot:
adr x0, handler
str x0, [sp, #0x80]
mov x0, #0x04000000
str x0, [sp, #0x88]
adr x0, restorer
str x0, [sp, #0x90]
str xzr, [sp, #0x98]
mov x0, #11
add x1, sp, #0x80
mov x2, #0
mov x3, #8
mov x8, #134
svc #0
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
add sp, sp, #0x100
blr x8
b 0xa61098
handler:
adrp x17, 0x2c19000
ldr x16, [x2, #0x130]
str x16, [x17, #0x00]
ldr x16, [x2, #0x30]
str x16, [x17, #0x08]
ldr x16, [x2, #0x38]
str x16, [x17, #0x10]
ldr x16, [x2, #0x40]
str x16, [x17, #0x18]
ldr x16, [x2, #0x48]
str x16, [x17, #0x20]
ldr x16, [x2, #0x118]
str x16, [x17, #0x28]
ldr x16, [x2, #0x128]
str x16, [x17, #0x30]
ldr x16, [x2, #0x28]
str x16, [x17, #0x38]
ldr x19, [x2, #0x128]
mov w20, #0
copy_stack:
cmp w20, #0x200
b.hs stack_done
ldr x16, [x19, x20]
str x16, [x17, x20]
add w20, w20, #8
b copy_stack
stack_done:
hang_h:
b hang_h
restorer:
mov x8, #139
svc #0
"""
code,_=ks.asm(asm,CAVE)
il[CAVE:CAVE+len(code)]=bytes(code)
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for i in md.disasm(bytes(code),CAVE):
    if i.mnemonic in ('svc','bl','blr') or 'handler' in i.op_str or 'restorer' in i.op_str:
        print(hex(i.address), i.mnemonic, i.op_str)
open('/tmp/opencode/libil2cpp_v20.so','wb').write(il)
print('v20 ok len',len(code))
