typedef unsigned long u64;
static long sys6(long nr,long a1,long a2,long a3,long a4,long a5,long a6){
 register long x8 __asm__("x8")=nr; register long x0 __asm__("x0")=a1; register long x1 __asm__("x1")=a2;
 register long x2 __asm__("x2")=a3; register long x3 __asm__("x3")=a4; register long x4 __asm__("x4")=a5; register long x5 __asm__("x5")=a6;
 __asm__ volatile("svc #0":"+r"(x0):"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5),"r"(x8):"memory"); return x0;}
static long sys3(long nr,long a1,long a2,long a3){return sys6(nr,a1,a2,a3,0,0,0);}
// proven style (dumper6): .rodata strings, manual digit+suffix via loops over literals
__attribute__((used)) void trace_pt(u64 marker,u64 a1,u64 a2,u64 *counter,char *scr){
 char *name=scr; long L=0; const char *pref="/data/user/0/com.aniplex.kirarafantasia/files/tr";
 for(int i=0;pref[i];i++) name[L++]=pref[i];
 unsigned long v=*counter; (*counter)++;
 char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
 const char *suf=".bin"; for(int i=0;suf[i];i++)name[L++]=suf[i]; name[L]=0;
 long fd=sys6(56,-100,(long)name,0x241,420,0,0); if(fd<0)return;
 u64 *hdr=(u64*)(scr+0x80); hdr[0]=marker; hdr[1]=a1; hdr[2]=a2; hdr[3]=v;
 sys3(64,fd,(long)hdr,32); sys3(57,fd,0,0);}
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
// dump_il2: x0=counter, x1=scratch, x2=which ; returns stage code, stores {stage,a,b,extra} at scr+0x7000
__attribute__((used)) unsigned long dump_il2(u64 *counter,char *scr,u64 which){
 u64 *st=(u64*)(scr+0x7000);
 st[0]=0x5100; st[1]=which; st[2]=0; st[3]=0;
 const char *mp="/proc/self/maps";
 long fd=sys6(56,-100,(long)mp,0,0,0,0);
 st[3]=(u64)fd;
 if(fd<0)return 0x5100;
 long mb=sys6(222,0,70000,3,0x22,-1,0);
 static char *mbuf; char *buf;
 if(mb<0&&mb>=-4095){ buf=scr+0x4000; }
 else { buf=(char*)mb; }
 mbuf=buf;
 long cap=(buf==scr+0x4000)?16000:69000;
 long tot=0; long r;
 while(tot<cap && (r=sys3(63,fd,(long)(buf+tot),8000))>0) tot+=r;
 sys3(57,fd,0,0); buf[tot]=0;
 st[0]=0x5101; st[1]=(u64)tot; st[2]=(u64)buf; st[3]=(u64)fd;
 { char *name=scr; long L=0; const char *pre9="/data/user/0/com.aniplex.kirarafantasia/files/zz";
   for(int q=0;pre9[q];q++)name[L++]=pre9[q];
   const char *suf9=".bin"; for(int q=0;suf9[q];q++)name[L++]=suf9[q]; name[L]=0;
   long f9=sys6(56,-100,(long)name,0x241,420,0,0);
   if(f9>=0){ u64 hh[4]; hh[0]=(u64)tot; hh[1]=(u64)fd; hh[2]=(u64)buf; hh[3]=(u64)mb; sys3(64,f9,(long)hh,32); sys3(57,f9,0,0); } }
 const char *need="libil2cpp.so";
 u64 idx=0; char *p=buf;
 while(*p){
   char *line=p; while(*p&&*p!='\n')p++; if(*p=='\n'){*p=0;p++;}
   int found=0; for(int i2=0;line[i2];i2++){int j=0;while(need[j]&&line[i2+j]==need[j])j++;if(!need[j]){found=1;break;}}
   if(!found)continue;
   if(idx!=which){idx++;continue;}
   int ii=0; while(line[ii]&&line[ii]!='-')ii++;
   if(!line[ii+12]){ st[0]=0x5103; st[1]=(u64)ii; st[2]=idx; return 0x5103; }
   u64 a=0,b=0; for(int k=0;k<ii;k++){char c=line[k];a=a*16+(c<='9'?c-'0':(c|32)-'a'+10);}
   for(int k=1;k<=12;k++){char c=line[ii+k];b=b*16+(c<='9'?c-'0':(c|32)-'a'+10);}
   st[0]=0x5104; st[1]=a; st[2]=b; st[3]=idx;
   {
     char *name=scr; long L=0; const char *pre2="/data/user/0/com.aniplex.kirarafantasia/files/zz";
     for(int q=0;pre2[q];q++)name[L++]=pre2[q];
     const char *suf2=".bin"; for(int q=0;suf2[q];q++)name[L++]=suf2[q]; name[L]=0;
     long f3=sys6(56,-100,(long)name,0x241,420,0,0);
     if(f3>=0){ u64 hh[2]; hh[0]=a; hh[1]=b; sys3(64,f3,(long)hh,16); sys3(57,f3,0,0); }
   }
   char *name=scr; long L=0; const char *pref="/data/user/0/com.aniplex.kirarafantasia/files/dump";
   for(int q=0;pref[q];q++)name[L++]=pref[q];
   unsigned long v=*counter; (*counter)++;
   char *t=scr+0x50; int n=0; if(!v)t[n++]='0'; while(v){t[n++]='0'+(v%10);v/=10;} while(n)name[L++]=t[--n];
   const char *suf=".bin"; for(int q=0;suf[q];q++)name[L++]=suf[q]; name[L]=0;
   long f2=sys6(56,-100,(long)name,0x241,420,0,0);
   st[3]=(u64)f2;
   if(f2<0)return 0x5104;
   u64 *hdr=(u64*)(scr+0x80); hdr[0]=a; hdr[1]=b-a; sys3(64,f2,(long)hdr,16);
   u64 off=0,len=b-a;
   while(off<len){long w=sys3(64,f2,(long)(a+off),(long)(len-off));
     if(w<=0){ u64 *zz=(u64*)(scr+0x6000); for(int q=0;q<512;q++)zz[q]=0; sys3(64,f2,(long)zz,4096); off+=4096; } else off+=(u64)w;}
   sys3(57,f2,0,0);
   st[0]=0x5106; return 0x5106;
 }
 st[0]=0x5105; st[1]=idx; st[2]=(u64)tot; st[3]=(u64)fd;
 return 0x5105;
}
