#!/usr/bin/env python3
import zipfile, os, sys
src="emu/uploads/kirara-fantasia-3.6.0.apk"
il2cpp=open('kf14fix/libil2cpp_patched.so','rb').read()
unity=open('kf14fix/libunity_patched.so','rb').read()
out=sys.argv[1] if len(sys.argv)>1 else 'kf14fix/kirara-3.6.0-android14-v2.apk'
zin=zipfile.ZipFile(src); zout=zipfile.ZipFile(out,"w")
for item in zin.infolist():
    if item.filename.startswith("META-INF/"): continue
    data=zin.read(item.filename)
    if item.filename=="lib/arm64-v8a/libil2cpp.so": data=il2cpp
    elif item.filename=="lib/arm64-v8a/libunity.so": data=unity
    comp=zipfile.ZIP_STORED if item.filename=="resources.arsc" else zipfile.ZIP_DEFLATED
    zi=zipfile.ZipInfo(item.filename, date_time=item.date_time)
    zi.compress_type=comp; zi.external_attr=item.external_attr; zi.create_system=item.create_system
    zout.writestr(zi,data)
zout.close(); print(out, os.path.getsize(out))
