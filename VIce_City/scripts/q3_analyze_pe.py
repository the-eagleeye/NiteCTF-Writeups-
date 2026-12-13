import pefile
v = pefile.PE("work/files/file.0x9387ca43bbc0.0x9387ca2a9520.ImageSectionObject.validator.exe.img")
for fi in v.FileInfo:                       # version info resource
    for e in fi:
        for st in getattr(e, "StringTable", []):
            for k, val in st.entries.items(): print(k.decode(), "=", val.decode())
print([i.dll.decode() for i in v.DIRECTORY_ENTRY_IMPORT])
