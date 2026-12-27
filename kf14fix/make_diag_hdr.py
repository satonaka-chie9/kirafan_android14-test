#!/usr/bin/env python3
import struct
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
# reuse v3 cave structure, add hdr dump to a fixed .data VA: pick zero area in RW LOAD1: file off 0x2c18000+? use VA 0x2c18000+0x1000
# LOAD1: offset 0x2c08000 vaddr 0x2c18000 filesz 0x4826f8. VA->off: off=vaddr-0x10000
DUMP_VA=0x2c19000
DUMP_OFF=DUMP_VA-0x10000
print('dump area orig bytes', il[DUMP_OFF:DUMP_OFF+0x40].hex())
CAVE=0x3c4104
def movz(rd,imm): return 0xD2800000|(imm<<5)|rd
def ldrU(rt,rn,off): return 0xF9400000|((off//8)<<10)|(rn<<5)|rt
def strU(rt,rn,off): return 0xF9000000|((off//8)<<10)|(rn<<5)|rt
def ldrsw(rt,rn,off): return 0xB9800000|((off//4)<<10)|(rn<<5)|rt
def strsw(rt,rn,off): return 0xB9000000|((off//4)<<10)|(rn<<5)|rt
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
def adrp(rd,page):
    imm=((page-0x3c4000)>>12) & 0x1fffff

    return 0x90000000|(((imm&3))<<29)|(((imm>>2)&0x7ffff)<<5)|rd
def add_imm(rd,rn,imm,sh=0): return 0x91000000|(sh<<22)|(imm<<10)|(rn<<5)|rd
words=[]; C=CAVE
def emit(w):
    global C; words.append(w); C+=4
# save args
for i,r in enumerate(range(9)): emit(strU(r,31,8+i*8))
# dump: x9 = adrp dump page ; x10=hdr
emit(adrp(9,DUMP_VA))
emit(ldrU(10,31,0x1490))  # hdr
emit(ldrU(11,31,0x14a8))  # segbase
emit(strU(11,9,0))        # [dump+0]=segbase
emit(ldrU(11,31,0x14a0))  # allocSize slot
emit(strU(11,9,8))
for k,off in enumerate([0,4,8,0xc,0x10,0x14,0x18,0x1c,0x20,0x24,0x28,0x2c]):
    emit(ldrsw(11,10,off)); emit(strU(11,9,0x10+k*8))
# skip mprotect (keep RW during entry - on emulator RWX-fail doesn't matter? orig mprotect replaced by branch anyway)
for i,r in enumerate(range(9)): emit(ldrU(r,31,8+i*8))
emit(0xD63F0100)  # blr x8
emit(b_off(C,0xa61098))
cave=b''.join(struct.pack('<I',w) for w in words)
il[CAVE:CAVE+len(cave)]=cave
il[0xa61094:0xa61094+4]=struct.pack('<I',b_off(0xa61094,CAVE))
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
open('kf14fix/libil2cpp_diag.so','wb').write(il)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for i in md.disasm(cave,CAVE): print(hex(i.address),i.mnemonic,i.op_str)
print('dump VA',hex(DUMP_VA),'off',hex(DUMP_OFF))
