import struct
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
DUMP_VA=0x2c19000; DUMP_OFF=DUMP_VA-0x10000
CAVE=0x3c4104
def movz(rd,imm): return 0xD2800000|(imm<<5)|rd
def ldrU(rt,rn,off): return 0xF9400000|((off//8)<<10)|(rn<<5)|rt
def strU(rt,rn,off): return 0xF9000000|((off//8)<<10)|(rn<<5)|rt
def ldrsw(rt,rn,off): return 0xB9800000|((off//4)<<10)|(rn<<5)|rt
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
def bl_off(a,b): return 0x94000000|(((b-a)//4)&0x3ffffff)
def adrp(rd,page,pc):
    imm=((page-(pc & ~0xfff))>>12)&0x1fffff
    return 0x90000000|(((imm&3))<<29)|(((imm>>2)&0x7ffff)<<5)|rd
def sub_sp(imm): return 0xD1000000|(imm<<10)|(31<<5)|31
def add_sp(imm): return 0x91000000|(imm<<10)|(31<<5)|31
words=[]; C=CAVE
def emit(w):
    global C; words.append(w); C+=4
emit(sub_sp(0x60))
for i,r in enumerate(range(9)): emit(strU(r,31,i*8))
emit(adrp(9,DUMP_VA,C))
emit(ldrU(10,31,0x1490+0x60))   # hdr slot (sp shifted by 0x60)
emit(ldrU(11,31,0x14a8+0x60))
emit(strU(11,9,0))
emit(ldrU(11,31,0x14a0+0x60))
emit(strU(11,9,8))
for k,off in enumerate([0,4,8,0xc,0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x2c]):
    emit(ldrsw(11,10,off)); emit(strU(11,9,0x10+k*8))
# mprotect(segbase,[hdr+0x18],RX=5) via wrapper
emit(ldrU(10,31,0x1490+0x60))
emit(ldrsw(2,10,0x18))
emit(ldrU(1,31,0x14a8+0x60))
emit(movz(3,5)); emit(movz(0,226)); emit(movz(4,0)); emit(movz(5,0)); emit(movz(6,0))
emit(bl_off(C,0xa65254))
for r in range(9): emit(ldrU(r,31,r*8))
emit(add_sp(0x60))
emit(0xD63F0100)
emit(b_off(C,0xa61098))
cave=b''.join(struct.pack('<I',w) for w in words)
il[CAVE:CAVE+len(cave)]=cave
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
open('kf14fix/libil2cpp_diag.so','wb').write(il)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for i in md.disasm(cave,CAVE): print(hex(i.address),i.mnemonic,i.op_str)
print('ok')
