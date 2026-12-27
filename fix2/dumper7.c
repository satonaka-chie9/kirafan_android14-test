typedef unsigned long u64;
static long sys6(long nr,long a1,long a2,long a3,long a4,long a5,long a6){
 register long x8 __asm__("x8")=nr; register long x0 __asm__("x0")=a1; register long x1 __asm__("x1")=a2;
 register long x2 __asm__("x2")=a3; register long x3 __asm__("x3")=a4; register long x4 __asm__("x4")=a5; register long x5 __asm__("x5")=a6;
 __asm__ volatile("svc #0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8):"memory"); return x0;}
static long sys3(long nr,long a1,long a2,long a3){return sys6(nr,a1,a2,a3,0,0,0);}
// x0=marker x1=arg1 x2=arg2 x3=counter x4=scratch  (same as dumper6 trace_pt)
__attribute__((used)) void trace_pt(u64 marker,u64 a1,u64 a2,u64 *counter,char *scr){
 char *name=scr; long L=0; const char *pref="/data/user/0/com.aniplex.kirarafantasia/files/tr";
 for(int i=0;pref[i];i++) name[L++]=pref[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 const char *suf=".bin"; for(int i=0;suf[i];i++)name[L++]=suf[i]; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=marker; hdr[1]=a1; hdr[2]=a2; hdr[3]=v;
 sys3(64,fd,(long)hdr,32); sys3(57,fd,0,0);}
// x0=ptr x1=len x2=counter x3=scratch (compatible w/ dumper6 dump_seg signature)
__attribute__((used)) void dump_seg(u64 ptr,u64 len,u64 *counter,char *scr){
 char *name=scr; long L=0; const char *pref="/data/user/0/com.aniplex.kirarafantasia/files/seg";
 for(int i=0;pref[i];i++) name[L++]=pref[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 const char *suf=".bin"; for(int i=0;suf[i];i++)name[L++]=suf[i]; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=ptr; hdr[1]=len; sys3(64,fd,(long)hdr,16);
 u64 off=0; while(off<len){long w=sys3(64,fd,(long)(ptr+off),(long)(len-off)); if(w<=0)break; off+=(u64)w;}
 sys3(57,fd,0,0);}
// x0=ptr x1=len x2=scratchdirbase.. : dump range to file named by 2-char prefix in rodata? Simpler:
// x0=ptr x1=len x2=counter x3=scratch x4=base64prefixptr -> file "D"+counter+".bin" with chosen prefix
// We reuse dump_seg naming with prefix "dump" instead:
__attribute__((used)) void dump_map(u64 ptr,u64 len,u64 *counter,char *scr){
 char *name=scr; long L=0; const char *pref="/data/user/0/com.aniplex.kirarafantasia/files/dump";
 for(int i=0;pref[i];i++) name[L++]=pref[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 const char *suf=".bin"; for(int i=0;suf[i];i++)name[L++]=suf[i]; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=ptr; hdr[1]=len; sys3(64,fd,(long)hdr,16);
 // page-by-page write, zero page on fault impossible (no signal handler): skips not possible; assume readable
 u64 off=0; while(off<len){long w=sys3(64,fd,(long)(ptr+off),(long)(len-off)); if(w<=0){ // write zeros for this page
   static const char z[4096]={0}; sys3(64,fd,(long)z,4096); off+=4096; } else off+=(u64)w;}
 sys3(57,fd,0,0);}
