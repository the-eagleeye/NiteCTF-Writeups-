#!/usr/bin/env python3
# Q5 - show the arguments BiosToolCommonDriver.sys passes when it creates its device object.
# DriverEntry calls IoCreateDeviceSecure (wdmsec helper) right before IoCreateSymbolicLink.
import re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

drv = sys.argv[1] if len(sys.argv) > 1 else "work/BiosToolCommonDriver.sys"
pe = pefile.PE(drv)
base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
iat = {i.address: i.name.decode() for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
cs = Cs(CS_ARCH_X86, CS_MODE_64)

def rip_target(ins):
    m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
    if m:
        return ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)

def wstr(va):                      # read a UTF-16 string from the image
    o = va - base
    e = o
    while img[e:e + 2] != b"\0\0":
        e += 2
    return img[o:e].decode("utf-16le")

text = [s for s in pe.sections if s.Name.startswith(b".text")][0]
code = list(cs.disasm(text.get_data(), base + text.VirtualAddress))
# the device-creating call = the first direct call after which IoCreateSymbolicLink follows
link = next(k for k, i in enumerate(code) if iat.get(rip_target(i)) == "IoCreateSymbolicLink")
k = max(j for j in range(link) if code[j].mnemonic == "call" and not code[j].op_str.startswith("qword"))
strings = [wstr(rip_target(i)) for i in code[k - 30:k] if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")]
print(f"call {code[k].op_str} (IoCreateDeviceSecure) at {code[k].address:#x}, argument setup:")
for i in code[k - 12:k + 1]:
    print(f"  {i.address:#x}: {i.mnemonic:6} {i.op_str}")
print("\nDeviceName  :", strings[0])
print("SDDL (DACL) :", strings[1])
chars = next(int(i.op_str.split(", ")[1], 16) for i in code[k - 12:k] if i.op_str.startswith("dword ptr [rsp + 0x20]"))
print(f"DeviceCharacteristics (5th arg, [rsp+0x20]) = {chars:#x}")
print("FILE_DEVICE_SECURE_OPEN (0x100) set?", bool(chars & 0x100))
