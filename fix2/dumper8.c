typedef unsigned long u64;
static long sys6(long nr,long a1,long a2,long a3,long a4,long a5,long a6){
 register long x8 __asm__("x8")=nr; register long x0 __asm__("x0")=a1; register long x1 __asm__("x1")=a2;
 register long x2 __asm__("x2")=a3; register long x3 __asm__("x3")=a4; register long x4 __asm__("x4")=a5; register long x5 __asm__("x5")=a6;
 __asm__ volatile("svc #0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8):"memory"); return x0;}
static long sys3(long nr,long a1,long a2,long a3){return sys6(nr,a1,a2,a3,0,0,0);}
static const char *TRP="/data/user/0/com.aniplex.kirarafantasia/files/tr";
static const char *SEGP="/data/user/0/com.aniplex.kirarafantasia/files/seg";
static const char *DMP="/data/user/0/com.aniplex.kirarafantasia/files/dump";
__attribute__((used)) void trace_pt(u64 marker,u64 a1,u64 a2,u64 *counter,char *scr){
 char *name=scr; long L=0;
 for(int i=0;TRP[i];i++) name[L++]=TRP[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 name[L++]='.';name[L++]='b';name[L++]='i';name[L++]=0; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=marker; hdr[1]=a1; hdr[2]=a2; hdr[3]=v;
 sys3(64,fd,(long)hdr,32); sys3(57,fd,0,0);}
__attribute__((used)) void dump_seg(u64 ptr,u64 len,u64 *counter,char *scr){
 char *name=scr; long L=0;
 for(int i=0;SEGP[i];i++) name[L++]=SEGP[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 name[L++]='.';name[L++]='b';name[L++]='i';name[L++]=0; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=ptr; hdr[1]=len; sys3(64,fd,(long)hdr,16);
 u64 off=0; while(off<len){long w=sys3(64,fd,(long)(ptr+off),(long)(len-off)); if(w<=0)break; off+=(u64)w;}
 sys3(57,fd,0,0);}
__attribute__((used)) void dump_map(u64 ptr,u64 len,u64 *counter,char *scr){
 char *name=scr; long L=0;
 for(int i=0;DMP[i];i++) name[L++]=DMP[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 name[L++]='.';name[L++]='b';name[L++]='i';name[L++]=0; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=ptr; hdr[1]=len; sys3(64,fd,(long)hdr,16);
 u64 off=0; while(off<len){long w=sys3(64,fd,(long)(ptr+off),(long)(len-off));
  if(w<=0){ u64 zz[512]; for(int i=0;i<512;i++)zz[i]=0; sys3(64,fd,(long)zz,4096); off+=4096; } else off+=(u64)w;}
 sys3(57,fd,0,0);}
// x0=scratch(>=0x8000 free; we use scr as maps buffer 0x6000.. then filename reuse) ; returns start in x0? just dump ranges of libil2cpp & any *.so packer modules? Dump each distinct libil2cpp.so mapping range in one file per FIRST mapping only plus second call dumps next.
static int starts_with(const char*s,const char*p){int i=0;while(p[i]){if(s[i]!=p[i])return 0;i++;}return 1;}
static int contains(const char*s,const char*p){for(int i=0;s[i];i++){int j=0;while(p[j]&&s[i+j]==p[j])j++;if(!p[j])return 1;}return 0;}
static u64 hexv(const char*s,int n){u64 v=0;for(int i=0;i<n;i++){char c=s[i];v=v*16+(c<='9'?c-'0':(c|32)-'a'+10);}return v;}
// dump_il2: x0=counter ptr, x1=scratch (>=16KB), x2=which index to dump (0-based among libil2cpp mappings)
__attribute__((used)) void dump_il2(u64 *counter,char *scr,u64 which){
 const char *mp="/proc/self/maps";
 long fd=sys6(56,-100,(long)mp,0,0,0,0); if(fd<0)return;
 char *buf=scr+0x4000; long tot=0; long r;
 while((r=sys3(78,fd,(long)(buf+tot),8192))>0){tot+=r; if(tot>8000)break;}
 sys3(57,fd,0,0); buf[tot<8192?tot:8192]=0;
 // iterate lines
 u64 idx=0; char *p=buf;
 while(*p){
   char *line=p; while(*p&&*p!='\n')p++; if(*p=='\n'){*p=0;p++;}
   if(!contains(line,"libil2cpp.so"))continue;
   if(idx!=which){idx++;continue;}
   // parse start-end
   int i=0; while(line[i]&&line[i]!='-')i++; u64 a=hexv(line, i); u64 b=hexv(line+i+1,12);
   // dump via dump_map logic inline with own counter/scratch
   char *name=scr; long L=0; for(int k=0;DMP[k];k++)name[L++]=DMP[k];
   unsigned long v=*counter; (*counter)++;
   char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
   name[L++]='.';name[L++]='b';name[L++]='i';name[L++]=0; name[L]=0;
   long f2=sys6(56,-100,(long)name,0x241,420,0,0); if(f2<0)return;
   u64 *hdr=(u64*)(scr+0x80); hdr[0]=a; hdr[1]=b-a; sys3(64,f2,(long)hdr,16);
   u64 off=0,len=b-a; while(off<len){long w=sys3(64,f2,(long)(a+off),(long)(len-off));
     if(w<=0){ u64 zz[512]; for(int q=0;q<512;q++)zz[q]=0; sys3(64,f2,(long)zz,4096); off+=4096; } else off+=(u64)w;}
   sys3(57,f2,0,0); return;
 }
 (void)starts_with;
}
