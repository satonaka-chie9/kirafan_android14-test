#!/usr/bin/env python3
"""Kirara Fantasia 3.6.0 Android14+ patch v2
- libil2cpp.so: p1+p2 (from previous session)
    p1: +0xa60f0d 0x18->0x0c   (mprotect length field offset in packer header)
    p2: +0xa60efc orr w0,w0,#2 -> nop  (prot RWX -> RX, Android14 W^X)
- libunity.so: resume-entry fix at 0x347834
    On context resume, x0 (ucontext ptr) is garbage -> SEGV on first reg store.
    Fix: branch to cave that recomputes x0 = sp+0x80c8, then jumps back to 0x347838
         (first store stp x2,x3,[x0,#0x10] is skipped; x0/x1 slots at uc+0/+8 keep values saved at first entry)
"""
import struct

def insn_bytes(*words):
    return b''.join(struct.pack('<I', w) for w in words)

# A64 encodings (verified by disassembling with capstone in comments):
# add x9, sp, #8, lsl #12   -> 0x91302009? compute below via assembler logic
# Use explicit encodings:
# ADD (immediate) 64-bit: sf=1,op=0,S=0,100010,sh,imm12,Rn,Rd -> 0x91000000 | (sh<<22)|(imm12<<10)|(Rn<<5)|Rd
def add_imm(rd, rn, imm12, sh=0, sf=1):
    base = 0x91000000 if sf else 0x11000000
    return base | (sh<<22) | (imm12<<10) | (rn<<5) | rd
def b_off(from_addr, to_addr):
    imm = (to_addr-from_addr)//4
    return 0x14000000 | (imm & 0x3ffffff)

CAVE = 0x3c4104
ENTRY = 0x347834
RESUME_AT = 0x347838  # stp x2,x3,[x0,#0x10]

cave = bytes()
cave += struct.pack('<I', add_imm(9, 31, 8, sh=1))   # add x9, sp, #8, lsl #12  (sp+0x8000)
cave += struct.pack('<I', add_imm(0, 9, 0xc8))       # add x0, x9, #0xc8        (uc)
cave += struct.pack('<I', b_off(CAVE+8, RESUME_AT))  # b 0x347838

entry_patch = struct.pack('<I', b_off(ENTRY, CAVE))  # b cave

print("cave insns:")
for i in range(0,len(cave),4): print(hex(CAVE+i), cave[i:i+4].hex())
print("entry patch:", entry_patch.hex())

# --- apply to libunity ---
orig_u = open('libs/360-arm64-v8a-libunity.so','rb').read()
u = bytearray(orig_u)
assert u[CAVE:CAVE+len(cave)] == b'\x00'*len(cave), "cave not zero!"
assert u[ENTRY:ENTRY+4] == bytes.fromhex('000400a9'), f"unexpected insn at entry: {u[ENTRY:ENTRY+4].hex()}"
u[CAVE:CAVE+len(cave)] = cave
u[ENTRY:ENTRY+4] = entry_patch
open('kf14fix/libunity_patched.so','wb').write(u)
print("libunity_patched.so written", len(u))

# --- apply p1+p2 to libil2cpp (verify against known-good p3_both.so) ---
orig_i = open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
known_p3 = open('fix/p3_both.so','rb').read()
il = bytearray(orig_i)
il[0xa60f0d] = 0x0c
il[0xa60efc:0xa60f00] = bytes.fromhex('1f2003d5')
assert bytes(il) == known_p3, "patched libil2cpp differs from known p3_both.so!"
open('kf14fix/libil2cpp_patched.so','wb').write(il)
print("libil2cpp_patched.so == p3_both.so OK")
