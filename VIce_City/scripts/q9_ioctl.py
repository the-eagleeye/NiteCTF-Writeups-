#!/usr/bin/env python3
# Q9 - find which IOCTL of BiosToolCommonDriver.sys writes to physical memory.
# 1) read IOCTL code -> handler from the IRP_MJ_DEVICE_CONTROL switch
# 2) in every handler, look for MmMapIoSpace + a memcpy (rep movsb) and print the copy direction
import re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

drv = sys.argv[1] if len(sys.argv) > 1 else "work/BiosToolCommonDriver.sys"
pe = pefile.PE(drv)
base, img = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
iat = {i.address: i.name.decode() for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
cs = Cs(CS_ARCH_X86, CS_MODE_64)

def disasm(addr, size=0x400):
    out = []
    for ins in cs.disasm(img[addr - base: addr - base + size], addr):
        out.append(ins)
        if ins.mnemonic in ("ret", "int3"):
            break
    return out

def rip_target(ins):
    m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ins.op_str)
    if m:
        return ins.address + ins.size + int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)

# DriverEntry stores the dispatch routine in DriverObject->MajorFunction[0xe] (IRP_MJ_DEVICE_CONTROL):
#   imul rax, rax, 0xe ; lea rdx, [rip+X] ; mov [rcx+rax+0x70], rdx
text = [s for s in pe.sections if s.Name.startswith(b".text")][0]
code = list(cs.disasm(text.get_data(), base + text.VirtualAddress))
dispatch = None
for a, b in zip(code, code[2:]):
    if a.mnemonic == "imul" and a.op_str.endswith(", 0xe") and b.mnemonic == "lea":
        dispatch = rip_target(b)
print(f"[*] IRP_MJ_DEVICE_CONTROL dispatch = {dispatch:#x}")

# switch: cmp [rsp+X], IOCTL ; je CASE   and every CASE does: call HANDLER
body = disasm(dispatch, 0x400)
cases = {}
for a, b in zip(body, body[1:]):
    if a.mnemonic == "cmp" and b.mnemonic == "je":
        cases[int(a.op_str.split(",")[-1], 16)] = int(b.op_str, 16)
for ioctl, case in sorted(cases.items()):
    handler = next(int(i.op_str, 16) for i in disasm(case, 0x20) if i.mnemonic == "call")
    ins = disasm(handler, 0x400)
    calls = [iat.get(rip_target(i), "") for i in ins if i.mnemonic == "call"]
    if "MmMapIoSpace" not in calls:
        continue
    # who is the destination (rdi) of rep movsb: the mapped physical page or the user buffer?
    movs = [i for i in ins if i.mnemonic.startswith("rep movs")]
    mapped_slot, rdi_src = None, None
    for i, nxt in zip(ins, ins[1:]):
        if iat.get(rip_target(i)) == "MmMapIoSpace" and nxt.op_str.endswith(", rax"):
            mapped_slot = nxt.op_str.split(",")[0].replace("qword ptr ", "")
        if i.mnemonic == "mov" and i.op_str.startswith("rdi,"):
            rdi_src = i.op_str.split(", ", 1)[1].replace("qword ptr ", "")
    verdict = ("no memcpy - only maps the page" if not movs else
               "WRITE: copies user buffer -> mapped physical page" if rdi_src == mapped_slot else
               "READ: copies mapped physical page -> user buffer")
    print(f"\n[+] IOCTL {ioctl:#x} -> handler {handler:#x}  calls: {', '.join(c for c in calls if c)}")
    print(f"    => {verdict}")
    for i in ins:
        t = rip_target(i)
        note = f"   ; {iat[t]}" if t in iat else ""
        if (t in iat and iat[t] in ("MmMapIoSpace", "MmUnmapIoSpace")) or i.mnemonic.startswith("rep movs") \
                or (movs and 0 < movs[0].address - i.address <= 0x30 and i.op_str.startswith(("rdi", "rsi", "rcx"))):
            print(f"    {i.address:#x}: {i.mnemonic:8} {i.op_str}{note}")
