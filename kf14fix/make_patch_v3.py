#!/usr/bin/env python3
"""v3 split-mprotect diagnostic (2026-12-26)
Loader 0xa60a84: mmap RW -> copy hdr+0x08 src -> decrypt -> flush icache ->
  mprotect(segbase,[hdr+0x18],RWX) -> blr segbase+[hdr+0x14] (segment init/entry does strb writes into segment data page segbase+0x36a160)
Android14 rejects RWX. p2 (whole-range RX) breaks in-segment writes.
v3: branch at blr site (0xa61094) to cave: save args -> mprotect RX over [hdr+0x18] -> restore -> blr x8 -> back.
Original RWX mprotect call (0xa60f28) is left in place (will FAIL on Android14, return ignored? loader checks result & logs, continues anyway per 0xa60f30 block) - wait, it branches to error path? At 0xa60f48 b.eq 0xa60fb4 on success-flag; on failure flag stays -> b.eq taken?? need care: replacing ONLY blr site keeps original failing RWX mprotect - loader may abort. So ALSO patch 0xa60f28 bl->b 0xa60fb4 to skip it entirely.
"""
import struct
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
CAVE=0x3c4104
assert il[CAVE:CAVE+0x100]==b'\x00'*0x100
def add_imm(rd,rn,imm,sh=0): return 0x91000000|(sh<<22)|(imm<<10)|(rn<<5)|rd
def movz(rd,imm): return 0xD2800000|(imm<<5)|rd
def ldrU(rt,rn,off): return 0xF9400000|((off//8)<<10)|(rn<<5)|rt
def strU(rt,rn,off): return 0xF9000000|((off//8)<<10)|(rn<<5)|rt
def ldrsw(rt,rn,off): return 0xB9800000|((off//4)<<10)|(rn<<5)|rt
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
def bl_off(a,b): return 0x94000000|(((b-a)//4)&0x3ffffff)
WRAP=0xa65254; BLR=0xa61094; RET=0xa61098
words=[]; C=CAVE
def emit(w):
    global C; words.append(w); C+=4
def emitbl(t):
    global C; words.append(bl_off(C,t)); C+=4
for i,r in enumerate(range(9)): emit(strU(r,31,8+i*8))
emit(ldrU(0,31,0x1490)); emit(ldrsw(2,0,0x18)); emit(ldrU(1,31,0x14a8))
emit(movz(3,5)); emit(movz(0,226)); emit(movz(4,0)); emit(movz(5,0)); emit(movz(6,0))
emitbl(WRAP)
for i,r in enumerate(range(9)): emit(ldrU(r,31,8+i*8))
emit(0xD63F0100)  # blr x8
emit(b_off(C,RET))
cave=b''.join(struct.pack('<I',w) for w in words)
il[CAVE:CAVE+len(cave)]=cave
# patch blr site -> cave
print('blr orig',il[BLR:BLR+4].hex())
il[BLR:BLR+4]=struct.pack('<I',b_off(BLR,CAVE))
# patch RWX mprotect bl (0xa60f28) -> b 0xa60fb4
print('mprot orig',il[0xa60f28:0xa60f28+4].hex())
il[0xa60f28:0xa60f28+4]=struct.pack('<I',b_off(0xa60f28,0xa60fb4))
open('kf14fix/libil2cpp_v3.so','wb').write(il)
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
md=Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
for i in md.disasm(cave,CAVE): print(hex(i.address),i.mnemonic,i.op_str)
print('OK v3 written',len(il))
