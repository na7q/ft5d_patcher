"""Minimal H8S/2000 disassembler (big-endian) for the FT-5D firmware work."""
import struct, sys

def B(n): return f"r{n}h" if n < 8 else f"r{n-8}l"
def W(n): return f"r{n}" if n < 8 else f"e{n-8}"
def L(n): return f"er{n & 7}"
CC = ["bra","brn","bhi","bls","bcc","bcs","bne","beq","bvc","bvs","bpl","bmi","bge","blt","bgt","ble"]
BITN = {0x60:"bset",0x61:"bnot",0x62:"bclr",0x63:"btst",0x70:"bset",0x71:"bnot",0x72:"bclr",0x73:"btst",
        0x74:"bor",0x75:"bxor",0x76:"band",0x77:"bld",0x67:"bst"}
IBIT = {"bor":"bior","bxor":"bixor","band":"biand","bld":"bild"}

class Dis:
    def __init__(s, data, base=0): s.d = data; s.base = base
    def w(s,a): return struct.unpack_from(">H", s.d, a-s.base)[0]
    def b(s,a): return s.d[a-s.base]
    def l(s,a): return struct.unpack_from(">I", s.d, a-s.base)[0]
    def s8(s,a):
        v=s.b(a); return v-256 if v>=128 else v
    def s16(s,a):
        v=s.w(a); return v-65536 if v>=32768 else v

    def mem(s, a):
        op=s.b(a); x=s.b(a+1); hi,lo=x>>4,x&15; st=bool(hi&8)
        if op in (0x68,0x69): return 2,('st' if st else 'ld'),lo,f"@{L(hi&7)}"
        if op in (0x6C,0x6D): return 2,('st' if st else 'ld'),lo,(f"@-{L(hi&7)}" if st else f"@{L(hi&7)}+")
        if op in (0x6E,0x6F): return 4,('st' if st else 'ld'),lo,f"@({s.s16(a+2):#x},{L(hi&7)})"
        if op in (0x6A,0x6B):
            m=hi&0xF
            if m in (0,8): return 4,('st' if m==8 else 'ld'),lo,f"@{s.w(a+2):#x}:16"
            if m in (2,0xA): return 6,('st' if m==0xA else 'ld'),lo,f"@{s.l(a+2):#x}:32"
            return None
        if op==0x78:
            op2=s.b(a+2); x2=s.b(a+3)
            if op2 not in (0x6A,0x6B): return None
            return 8,('st' if x2&0x80 else 'ld'),x2&15,f"@({s.l(a+4):#x},{L(hi&7)})"
        return None

    def dis(s,a):
        try: return s._dis(a)
        except Exception: return 2,f".word {s.w(a):#06x} ; err"

    def shift(s,h1,l1,n1,n2):
        sizes={0:'b',1:'b',4:'w',5:'w',3:'l',7:'l'}; base=h1&7
        if base in sizes:
            sz=sizes[base]; amt="#2," if base in (1,5,7) else ""
            return 2,f"{n1 if h1<8 else n2}.{sz} {amt}{ {'b':B,'w':W,'l':L}[sz](l1) }"
        return 2,".word ?"

    def ext01(s,a):
        b1=s.b(a+1); h1,l1=b1>>4,b1&15; c2=s.b(a+2)
        if b1==0x00:
            m=s.mem(a+2)
            if m:
                ln,k,rf,o=m; return 2+ln,(f"mov.l {o},{L(rf)}" if k=='ld' else f"mov.l {L(rf)},{o}")
        if h1==1 and l1<=3 and c2==0x6D:
            n=l1+2; x=s.b(a+3); r=x&7
            if (x>>4)==7: return 4,f"ldm.l @sp+,er{r}-er{r+n-1}"
            if (x>>4)==0xF: return 4,f"stm.l er{r}-er{r+n-1},@-sp"
        if h1==4 and l1 in (0,1):
            t='ccr' if l1==0 else 'exr'
            if c2 in (4,5,6,7): return 4,f"{['orc','xorc','andc','ldc'][c2-4]} #{s.b(a+3):#x},{t}"
            m=s.mem(a+2)
            if m:
                ln,k,rf,o=m; return 2+ln,(f"ldc.w {o},{t}" if k=='ld' else f"stc.w {t},{o}")
        if b1==0x80: return 2,"sleep"
        if b1==0xC0 and c2 in (0x50,0x52):
            x=s.b(a+3); return 4,("mulxs.b %s,%s"%(B(x>>4),W(x&15))) if c2==0x50 else ("mulxs.w %s,%s"%(W(x>>4),L(x&15)))
        if b1==0xD0 and c2 in (0x51,0x53):
            x=s.b(a+3); return 4,("divxs.b %s,%s"%(B(x>>4),W(x&15))) if c2==0x51 else ("divxs.w %s,%s"%(W(x>>4),L(x&15)))
        if b1==0xF0 and c2 in (0x64,0x65,0x66):
            x=s.b(a+3); return 4,f"{ {0x64:'or.l',0x65:'xor.l',0x66:'and.l'}[c2] } {L(x>>4)},{L(x&15)}"
        return 2,f".word {s.w(a):#06x}"

    def bitop(s,a,off,addr):
        b2=s.b(a+off); b3=s.b(a+off+1); h3=b3>>4
        if b2 in BITN:
            n=BITN[b2]
            if b2 in (0x60,0x61,0x62,0x63): return off+2,f"{n} {B(h3)},{addr}"
            if b2 in (0x74,0x75,0x76,0x77):
                if h3&8: n=IBIT[n]
                return off+2,f"{n} #{h3&7},{addr}"
            if b2==0x67: return off+2,f"{'bst' if h3<8 else 'bist'} #{h3&7},{addr}"
            return off+2,f"{n} #{h3&7},{addr}"
        return None

    def _dis(s,a):
        b0=s.b(a); b1=s.b(a+1); h0,l0=b0>>4,b0&15; h1,l1=b1>>4,b1&15; w=s.w(a)
        if b0==0 and b1==0: return 2,"nop"
        if b0==1: return s.ext01(a)
        if b0==2: return 2,f"stc {'exr' if h1 else 'ccr'},{B(l1)}"
        if b0==3: return 2,f"ldc {B(l1)},{'exr' if h1 else 'ccr'}"
        if b0 in (4,5,6,7) and False: pass
        if b0==4: return 2,f"orc #{b1:#x},ccr"
        if b0==5: return 2,f"xorc #{b1:#x},ccr"
        if b0==6: return 2,f"andc #{b1:#x},ccr"
        if b0==7: return 2,f"ldc #{b1:#x},ccr"
        if b0==8: return 2,f"add.b {B(h1)},{B(l1)}"
        if b0==9: return 2,f"add.w {W(h1)},{W(l1)}"
        if b0==0x0A:
            if h1==0: return 2,f"inc.b {B(l1)}"
            if h1&8: return 2,f"add.l {L(h1)},{L(l1)}"
        if b0==0x0B:
            t={0:"adds #1,%s",5:"inc.w #1,%s",7:"inc.l #1,%s",8:"adds #2,%s",9:"adds #4,%s",0xD:"inc.w #2,%s",0xF:"inc.l #2,%s"}
            if h1 in t: return 2,t[h1]%(W(l1) if h1 in (5,0xD) else L(l1))
        if b0==0x0C: return 2,f"mov.b {B(h1)},{B(l1)}"
        if b0==0x0D: return 2,f"mov.w {W(h1)},{W(l1)}"
        if b0==0x0E: return 2,f"addx {B(h1)},{B(l1)}"
        if b0==0x0F:
            if h1==0: return 2,f"daa {B(l1)}"
            if h1&8: return 2,f"mov.l {L(h1)},{L(l1)}"
        if b0==0x10: return s.shift(h1,l1,"shll","shal")
        if b0==0x11: return s.shift(h1,l1,"shlr","shar")
        if b0==0x12: return s.shift(h1,l1,"rotxl","rotl")
        if b0==0x13: return s.shift(h1,l1,"rotxr","rotr")
        if b0==0x14: return 2,f"or.b {B(h1)},{B(l1)}"
        if b0==0x15: return 2,f"xor.b {B(h1)},{B(l1)}"
        if b0==0x16: return 2,f"and.b {B(h1)},{B(l1)}"
        if b0==0x17:
            m={0:("not.b",B),1:("not.w",W),3:("not.l",L),5:("extu.w",W),7:("extu.l",L),8:("neg.b",B),9:("neg.w",W),0xB:("neg.l",L),0xD:("exts.w",W),0xF:("exts.l",L)}
            if h1 in m: return 2,f"{m[h1][0]} {m[h1][1](l1)}"
        if b0==0x18: return 2,f"sub.b {B(h1)},{B(l1)}"
        if b0==0x19: return 2,f"sub.w {W(h1)},{W(l1)}"
        if b0==0x1A:
            if h1==0: return 2,f"dec.b {B(l1)}"
            if h1&8: return 2,f"sub.l {L(h1)},{L(l1)}"
        if b0==0x1B:
            t={0:"subs #1,%s",5:"dec.w #1,%s",7:"dec.l #1,%s",8:"subs #2,%s",9:"subs #4,%s",0xD:"dec.w #2,%s",0xF:"dec.l #2,%s"}
            if h1 in t: return 2,t[h1]%(W(l1) if h1 in (5,0xD) else L(l1))
        if b0==0x1C: return 2,f"cmp.b {B(h1)},{B(l1)}"
        if b0==0x1D: return 2,f"cmp.w {W(h1)},{W(l1)}"
        if b0==0x1E: return 2,f"subx {B(h1)},{B(l1)}"
        if b0==0x1F:
            if h1==0: return 2,f"das {B(l1)}"
            if h1&8: return 2,f"cmp.l {L(h1)},{L(l1)}"
        if h0==2: return 2,f"mov.b @{0xFFFF00|b1:#x}:8,{B(l0)}"
        if h0==3: return 2,f"mov.b {B(l0)},@{0xFFFF00|b1:#x}:8"
        if h0==4: return 2,f"{CC[l0]} {a+2+s.s8(a+1):#x}"
        if b0==0x50: return 2,f"mulxu.b {B(h1)},{W(l1)}"
        if b0==0x51: return 2,f"divxu.b {B(h1)},{W(l1)}"
        if b0==0x52: return 2,f"mulxu.w {W(h1)},{L(l1)}"
        if b0==0x53: return 2,f"divxu.w {W(h1)},{L(l1)}"
        if b0==0x54 and b1==0x70: return 2,"rts"
        if b0==0x55: return 2,f"bsr {a+2+s.s8(a+1):#x}"
        if b0==0x56 and b1==0x70: return 2,"rte"
        if b0==0x57: return 2,f"trapa #{h1>>0}"
        if b0==0x58 and l1==0: return 4,f"{CC[h1]} {a+4+s.s16(a+2):#x}"
        if b0==0x59 and b1&0x8F==0: return 2,f"jmp @{L(h1)}"
        if b0==0x5A: return 4,f"jmp @{s.l(a)&0xFFFFFF:#x}"
        if b0==0x5B: return 2,f"jmp @@{b1:#x}"
        if b0==0x5C and b1==0: return 4,f"bsr {a+4+s.s16(a+2):#x}"
        if b0==0x5D and b1&0x8F==0: return 2,f"jsr @{L(h1)}"
        if b0==0x5E: return 4,f"jsr @{s.l(a)&0xFFFFFF:#x}"
        if b0==0x5F: return 2,f"jsr @@{b1:#x}"
        if b0==0x60: return 2,f"bset {B(h1)},{B(l1)}"
        if b0==0x61: return 2,f"bnot {B(h1)},{B(l1)}"
        if b0==0x62: return 2,f"bclr {B(h1)},{B(l1)}"
        if b0==0x63: return 2,f"btst {B(h1)},{B(l1)}"
        if b0==0x64: return 2,f"or.w {W(h1)},{W(l1)}"
        if b0==0x65: return 2,f"xor.w {W(h1)},{W(l1)}"
        if b0==0x66: return 2,f"and.w {W(h1)},{W(l1)}"
        if b0==0x67: return 2,f"{'bst' if h1<8 else 'bist'} #{h1&7},{B(l1)}"
        if b0==0x6A and (b1&0xF7) in (0x10,0x30):
            if (b1&0xF0)==0x10: r=s.bitop(a,4,f"@{s.w(a+2):#x}:16")
            else: r=s.bitop(a,6,f"@{s.l(a+2):#x}:32")
            if r: return r
        if 0x68<=b0<=0x6F or b0==0x78:
            sz='b' if b0 in (0x68,0x6A,0x6C,0x6E) else 'w'
            if b0==0x78: sz='b' if s.b(a+2)==0x6A else 'w'
            m=s.mem(a)
            if m:
                ln,k,rf,o=m; r=B(rf) if sz=='b' else W(rf)
                return ln,(f"mov.{sz} {o},{r}" if k=='ld' else f"mov.{sz} {r},{o}")
        if b0 in (0x70,0x71,0x72,0x73): return 2,f"{BITN[b0]} #{(b1>>4)&7},{B(l1)}"
        if b0 in (0x74,0x75,0x76,0x77):
            n=["bor","bxor","band","bld"][b0-0x74]
            if h1&8: n=IBIT[n]
            return 2,f"{n} #{h1&7},{B(l1)}"
        if b0==0x79 and h1<7: return 4,f"{['mov.w','add.w','cmp.w','sub.w','or.w','xor.w','and.w'][h1]} #{s.w(a+2):#x},{W(l1)}"
        if b0==0x7A and h1<7: return 6,f"{['mov.l','add.l','cmp.l','sub.l','or.l','xor.l','and.l'][h1]} #{s.l(a+2):#x},{L(l1)}"
        if b0==0x7B and w in (0x7B5C,0x7BD4): return 4,"eepmov"+(".b" if w==0x7B5C else ".w")
        if b0 in (0x7C,0x7D,0x7E,0x7F):
            tgt=f"@{L(h1)}" if b0 in (0x7C,0x7D) else f"@{0xFFFF00|b1:#x}:8"
            r=s.bitop(a,2,tgt)
            if r: return r
        if h0==8: return 2,f"add.b #{b1:#x},{B(l0)}"
        if h0==9: return 2,f"addx #{b1:#x},{B(l0)}"
        if h0==0xA: return 2,f"cmp.b #{b1:#x},{B(l0)}"
        if h0==0xB: return 2,f"subx #{b1:#x},{B(l0)}"
        if h0==0xC: return 2,f"or.b #{b1:#x},{B(l0)}"
        if h0==0xD: return 2,f"xor.b #{b1:#x},{B(l0)}"
        if h0==0xE: return 2,f"and.b #{b1:#x},{B(l0)}"
        if h0==0xF: return 2,f"mov.b #{b1:#x},{B(l0)}"
        return 2,f".word {w:#06x}"

    def listing(s,start,end):
        a=start; out=[]
        while a<end:
            ln,t=s.dis(a)
            out.append(f"{a:06x}: {s.d[a-s.base:a-s.base+ln].hex(' '):<24} {t}"); a+=ln
        return "\n".join(out)

def main(img, start, end):
    print(Dis(img).listing(start, end))
