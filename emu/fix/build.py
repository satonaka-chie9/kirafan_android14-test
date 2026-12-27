import zipfile,sys,os
src="uploads/kirara-fantasia-3.6.0.apk"
patched=sys.argv[1]; out=sys.argv[2]
zin=zipfile.ZipFile(src)
zout=zipfile.ZipFile(out,"w")
for item in zin.infolist():
    data=zin.read(item.filename)
    if item.filename=="lib/arm64-v8a/libil2cpp.so":
        data=open(patched,"rb").read()
    if item.filename.startswith("META-INF/"):
        continue
    comp=zipfile.ZIP_STORED if item.filename=="resources.arsc" else zipfile.ZIP_DEFLATED
    # preserve ZipInfo
    zi=zipfile.ZipInfo(item.filename, date_time=item.date_time)
    zi.compress_type=comp; zi.external_attr=item.external_attr; zi.create_system=item.create_system
    zout.writestr(zi,data)
zout.close(); print(out, os.path.getsize(out))
