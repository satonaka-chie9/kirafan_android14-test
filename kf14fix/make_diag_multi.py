import struct
orig=open('libs/360-arm64-v8a-libil2cpp.so','rb').read()
il=bytearray(orig)
DUMP_VA=0x2c19000; CAVE=0x3c4104
def movz(rd,imm): return 0xD2800000|(imm<<5)|rd
def ldrU(rt,rn,off): return 0xF9400000|((off//8)<<10)|(rn<<5)|rt
def strU(rt,rn,off): return 0xF9000000|((off//8)<<10)|(rn<<5)|rt
def ldrbU(rt,rn,off): return 0x39400000|(off<<10)|(rn<<5)|rt
def strbU(rt,rn,off): return 0x39000000|(off<<10)|(rn<<5)|rt
def ldrsw(rt,rn,off): return 0xB9800000|((off//4)<<10)|(rn<<5)|rt
def b_off(a,b): return 0x14000000|(((b-a)//4)&0x3ffffff)
def bl_off(a,b): return 0x94000000|(((b-a)//4)&0x3ffffff)
def cbz(rt,off_words,base): return 0xB4000000|((off_words&0x7ffff)<<5)|rt
def adrp(rd,page,pc):
    imm=((page-(pc & ~0xfff))>>12)&0x1fffff
    return 0x90000000|(((imm&3))<<29)|(((imm>>2)&0x7ffff)<<5)|rd
def add_imm(rd,rn,imm,sh=0): return 0x91000000|(sh<<22)|(imm<<10)|(rn<<5)|rd
def sub_sp(imm): return 0xD1000000|(imm<<10)|(31<<5)|31
def add_sp(imm): return 0x91000000|(imm<<10)|(31<<5)|31
words=[]; C=CAVE
def emit(w):
    global C; words.append(w); C+=4
emit(sub_sp(0x60))
for i,r in enumerate(range(9)): emit(strU(r,31,i*8))
# idx = mem[DUMP_VA]  (byte counter char)
emit(adrp(9,DUMP_VA,C))                    # x9=dump page
emit(ldrbU(11,9,0))
emit(strU(11,9,8))                          # save old idx at +8? we'll just compute dst below
# dst = x9 + 0x100 + idx*0x48 : x11=idx; x12=idx*72 = idx<<3 + idx<<6
emit(add_imm(12,11,0,0))  # placeholder replaced below: use logical shifts
words.pop(); C-=4
def lsl(rd,rn,sa): return 0xD3400000|((sa&63)<<10)|(rn<<5)|rd  # UBFM lsl alias l=64-sa
def emit_lsl(rd,rn,sa): emit(0x9AC00000|(sa<<16)|(rn<<5)|rd)  # LSLV? no...
# simpler: x12 = idx*9 ; x12 = x12<<3 (=idx*72)
emit(0x91000000|(0<<10)|(11<<5)|12)  # add x12,x11,#0 copy
# multiply by 9: x13=x11<<3; x12+=x11  (add shifted reg: ADD x12,x11,x13) encoding ADD (shifted reg) 0x8B000000|rm<<16|imm6<<10|rn<<5|rd with shift LSL imm6
words.pop(); C-=4
emit(add_imm(12,11,0))                      # x12=idx
emit(0x8B030CEC)                             # add x12, x11, x11, lsl #3  -> idx*9 (imm6=3 at bits10-15: 0x8B03_0CEC? verify by disasm later)
emit(0x91000000|(3<<10)|(12<<5)|12)          # add x12,x12,#?? no lsl imm... use UBFM: lsl x12,x12,#3 = UBFM x12,x12,#(61),#60? encoding 0xD360FC0C? Let's disasm-check after build and fix.
emit(add_imm(13,9,0x100))
emit(0x8B0C012D)                             # add x13, x9, x12, lsl?? placeholder
# --- simpler robust approach: dst computed via loop-free explicit: x12 = idx; repeat: x12 = x12 + (x12<<3) done via ADD shifted-reg (verified below) ---
# To avoid encoding mistakes, STOP here and verify encodings with capstone in a probe before finalizing.
print('probe encodings needed')
