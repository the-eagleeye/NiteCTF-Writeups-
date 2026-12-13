---
title: "Vice City"
ctf: "niteCTF 2026"
date: 2026-12-12
category: reverse / forensics (memory)
difficulty: medium
flag_format: "nite{...}"
---

# Vice City

## Summary

We get a 5 GB RAM dump (`memory.raw`) of a Windows 11 24H2 box and a remote quiz (`ncat --ssl vicecity.challsa.nitectf.com 1337`) with 11 questions about what happened on it. Answer all 11 and the server prints the flag.

The story in the dump: the victim downloaded a "GTA 6 crack". Its `validator.exe` is really a signed Sysinternals **BGInfo** that side-loads a malicious `snmpapi.dll` from its own folder. The DLL is copied to `ProgramData` as `amdfwtk.dll` and run through `rundll32`. It loads a signed but vulnerable driver, **BiosToolCommonDriver.sys**, and uses the driver's physical-memory write to:
1. give a hidden `cmd.exe` the **lsass** token,
2. unlink that `cmd.exe` from the process list,
3. wipe one process-creation callback slot, so the monitoring driver (Sysmon) stops seeing new processes.

Tools: Volatility 3 (2.27.0), volshell, Python (`pefile`, `capstone`).

---

## Setup

```bash
# download the mirror (Google Drive needs confirm=t for big files) and extract
curl -L "https://drive.usercontent.google.com/download?id=1qTE16NFhfSgrg5i8gdMjG4Yh8CwYu0Lq&export=download&confirm=t" -o public.tar.gz
tar xzf public.tar.gz
M=public/memory.raw          # 5 GB Windows 11 24H2 (build 26100) dump

# save the outputs of the plugins I kept coming back to
vol -f $M windows.filescan > work/windows.filescan.txt
vol -f $M windows.cmdline  > work/windows.cmdline.txt
vol -f $M windows.pslist   > work/windows.pslist.txt
vol -f $M windows.psscan   > work/windows.psscan.txt
```

## First look: what did the victim run?

I started with the file cache and grepped for the user's Downloads folder:

![filescan Downloads](images/01_filescan_downloads.png)

A GTA6 zip and an extracted folder holding `validator.exe`, `serial.txt` and **`snmpapi.dll`**. That last one is the red flag: `snmpapi.dll` is a real Windows DLL that lives in `System32`, so a copy sitting next to an `.exe` in Downloads usually means **DLL side-loading**.

Was it actually executed? `windows.cmdline` says yes:

![cmdline validator](images/02_cmdline_validator.png)

`/timer:0` is a BGInfo command-line option, the first hint about what `validator.exe` really is. It isn't in `pslist`, because it had already exited when the memory was captured. That's why I went through the file cache and command lines instead.

I dumped the files from the cache by their FileObject address:

```bash
mkdir -p work/files
vol -f $M -o work/files windows.dumpfiles --virtaddr 0x9387ca430b30   # serial.txt
vol -f $M -o work/files windows.dumpfiles --virtaddr 0x9387ca43bbc0   # validator.exe
vol -f $M -o work/files windows.dumpfiles --virtaddr 0x9387ca463940   # snmpapi.dll
```

![dumpfiles](images/03_dumpfiles.png)

Each file comes out twice:
- `...ImageSectionObject...img`: the file as it was mapped to run. **I used this one for PE analysis.**
- `...DataSectionObject...dat`: the file as it was read from disk, which can be incomplete.

`serial.txt` is the bait, telling the victim to run `validator.exe`:

![serial.txt](images/04_serial_txt.png)

---

## Q1: Referrer URL of the download

> *[1/11] The victim ran a binary out of an archive he downloaded. Windows recorded where it came from in a stream on the downloaded file. Give the full URL recorded as the referrer.*

"A stream on the downloaded file" means the **`Zone.Identifier` alternate data stream**, also called the Mark of the Web. When a browser saves a download, Windows attaches a hidden text stream named `Zone.Identifier` to it. That's what triggers the "this file came from the internet" warning. It looks like this:

```
[ZoneTransfer]
ZoneId=3              <- 3 = Internet zone
ReferrerUrl=...       <- the web page the user was on
HostUrl=...           <- the actual download link
```

`windows.filescan` doesn't list alternate data streams as separate files. The stream is small text stored in the file's metadata, so I searched the raw dump for it directly:

```bash
LC_ALL=C grep -a -A3 "\[ZoneTransfer\]" $M | grep -a -E "ZoneId|ReferrerUrl|HostUrl" | sort -u > zoneid.txt
cat zoneid.txt | grep -a "https"
```

- `-a`: treat the binary dump as text.
- `-A3`: also print the 3 lines after `[ZoneTransfer]`.
- `LC_ALL=C`: makes the search much faster (about 15 s on the 5 GB dump).
- `sort -u`: the same block sits in memory several times, so drop duplicates.

![Zone.Identifier](images/05_q1_zone_identifier.png)

`HostUrl` points at `GTA6_PC_unofficial_b2026.zip`, the same zip seen in `filescan`, so this is the stream for the right file. The question asks for the **referrer**, so the answer is the `ReferrerUrl` value, not `HostUrl`.

A quicker one-liner gives the same result (the empty one and the `%s` one are template text inside Windows binaries, not data):

```bash
LC_ALL=C grep -a -o "ReferrerUrl=[ -~]*" $M | sort | uniq -c
#   3 ReferrerUrl=
#   4 ReferrerUrl=https://scene404.to/releases/gta6-pc-b2026
#   1 ReferrerUrl=%s
```

**Answer:** `https://scene404.to/releases/gta6-pc-b2026`

---

## Q2: TimeDateStamp of the side-loaded DLL

Some background first:
- **Side-loading:** Windows looks for a program's DLLs in the program's own folder first, before `System32`. The attacker put a fake `snmpapi.dll` next to a trusted, signed program; when the program runs, it loads the fake DLL.
- **TimeDateStamp:** a 4-byte field in every PE (exe/dll) header recording when the compiler built it.

Which copy is the side-loaded one?

```bash
grep -i "snmpapi" work/windows.filescan.txt
# 0x9387c858e910  \Windows\System32\snmpapi.dll                               <- real
# 0x9387ca440080  \Windows\System32\snmpapi.dll                               <- real
# 0x9387ca463940  \Users\lab\Downloads\GTA6_PC_unofficial_b2026\snmpapi.dll    <- FAKE
```

I'd already dumped `0x9387ca463940` above. Reading the field with pefile:

![TimeDateStamp](images/06_q2_timedatestamp.png)

You can also read it by hand with `xxd`, which is a good way to learn where the field sits in the PE format:

```bash
F=work/files/file.0x9387ca463940.0x9387c9ff2720.ImageSectionObject.snmpapi.dll.img
xxd -l 2 $F            # 4d5a = "MZ"; every PE file starts with this
xxd -s 0x3c -l 4 $F    # 80 00 00 00 -> e_lfanew = 0x80, the "PE" header offset
xxd -s 0x88 -l 4 $F    # 3d 51 19 6b -> TimeDateStamp
```

- At offset `0x3C`, the DOS header stores where the PE header starts: here `0x80`.
- The PE header begins with `PE\0\0` (4 bytes), then Machine (2 bytes) and NumberOfSections (2 bytes). That puts TimeDateStamp at **`0x80 + 8 = 0x88`**.
- The bytes there are `3d 51 19 6b`. x86 stores numbers little-endian (lowest byte first), so read them in reverse: **`0x6b19513d`**.

Sanity check: `0x6b19513d` as a Unix time is **2026-12-09 13:01:49 UTC**, seconds before `validator.exe` was launched (13:02). The DLL was freshly built for this attack.

**Answer:** `0x6b19513d`

---

## Q3: What `validator.exe` really is (OriginalFilename)

```bash
file work/files/file.0x9387ca43bbc0.0x9387ca2a9520.ImageSectionObject.validator.exe.img
```

![file validator](images/07_q3_file.png)

Then I read its version-info resource and import table with a short pefile script:

```python
# analyze_pe.py
import pefile
v = pefile.PE("work/files/file.0x9387ca43bbc0.0x9387ca2a9520.ImageSectionObject.validator.exe.img")
for fi in v.FileInfo:                       # version info resource
    for e in fi:
        for st in getattr(e, "StringTable", []):
            for k, val in st.entries.items(): print(k.decode(), "=", val.decode())
print([i.dll.decode() for i in v.DIRECTORY_ENTRY_IMPORT])
```

![analyze_pe](images/08_q3_analyze_pe.png)

| Field | Value | What it tells you |
|---|---|---|
| OriginalFilename | **`BGInfo.exe`** | it's not a "validator"; it's renamed Sysinternals BGInfo |
| CompanyName | Sysinternals | a legitimate, Microsoft-signed tool (its Authenticode signature block is 10008 bytes) |
| Imports | `snmpapi.dll` | Windows loads DLLs from the program's own folder first, so it loads the fake one |

The fake DLL's exports copy the real `snmpapi.dll` (`SnmpSvcGetUptime`, `SnmpUtilOidCpy`, `SnmpUtilOidNCmp`) so BGInfo doesn't crash. There's also one extra export, **`AMDFirmwareInit`**: the malicious entry point. It comes back in Q4.

**Answer:** `BGInfo.exe`

---

## Q4: The LOLBin command line

> *[4/11] The elevated stage was launched through a signed Windows binary used as a LOLBin, and its command line is still recoverable. Give the host image name, the DLL, and the export it invoked, in the form host.exe,module.dll,Export*

A **LOLBin** ("Living Off the Land Binary") is a legitimate, Microsoft-signed Windows program that attackers use to run their own code, so security tools see a trusted program doing the work. `rundll32.exe` is the classic example: `rundll32.exe <path\to\file.dll>,<ExportName>` loads the DLL and calls the named export. Others to look for are `regsvr32`, `mshta`, `msiexec`, `cmstp`, `odbcconf` and `installutil`.

Volatility reads every process's command line from its memory (the PEB), so I grepped the saved output for LOLBins:

```bash
grep -iE "rundll32|regsvr32|mshta|msiexec|cmstp|odbcconf|installutil" work/windows.cmdline.txt
```
```
7908    rundll32.exe    rundll32.exe C:\ProgramData\AMD\calib\amdfwtk.dll,AMDFirmwareInit
```

| Part | Value |
|---|---|
| host image | `rundll32.exe` |
| DLL | `amdfwtk.dll` (full path `C:\ProgramData\AMD\calib\`) |
| export | `AMDFirmwareInit` |

Is it really the "elevated stage"?

```bash
grep -E "^(7908|7592)\s" work/windows.pslist.txt work/windows.psscan.txt | cut -f1-9
```
```
work/windows.psscan.txt:7592  7908  cmd.exe       0x9387c9f330c0  5  -  0  False  2026-12-09 13:02:07.000000 UTC
work/windows.psscan.txt:7908  7876  rundll32.exe  0x9387ca2ab080  5  -  0  False  2026-12-09 13:02:06.000000 UTC
work/windows.pslist.txt:7908  7876  rundll32.exe  0x9387ca2ab080  5  -  0  False  2026-12-09 13:02:06.000000 UTC
```

- It started at 13:02:06, seconds after `validator.exe` ran and right after the DLL's build time (13:01:49).
- It runs in **session 0** (the `0` before `False`), not the user's desktop session, a sign it was started elevated.
- It spawned a `cmd.exe` (PID 7592), which shows up only in `psscan`. That's the hidden process in Q6.

To confirm `amdfwtk.dll` is the same malware, I dumped it (`grep -i amdfwtk work/windows.filescan.txt` gives `0x9387ca5819e0`) and checked its exports:

```bash
vol -f $M -o work/files windows.dumpfiles --virtaddr 0x9387ca5819e0
python3 -c "import pefile; p=pefile.PE('work/files/file.0x9387ca5819e0.0x9387c9d3fba0.ImageSectionObject.amdfwtk.dll.img'); print([e.name.decode() for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name], hex(p.FILE_HEADER.TimeDateStamp))"
```
```
['AMDFirmwareInit', 'SnmpSvcGetUptime', 'SnmpUtilOidCpy', 'SnmpUtilOidNCmp'] 0x6b19513d
```

These are the same exports and the same TimeDateStamp as the fake `snmpapi.dll` from Q2. The attacker copied the side-loaded DLL to `ProgramData` under an innocent "AMD" name and ran it again through rundll32.

**Answer:** `rundll32.exe,amdfwtk.dll,AMDFirmwareInit`

---

## Q5: The missing device characteristic

> *[5/11] The driver's device object is created without a characteristics flag that would make Windows enforce its DACL on opens performed through the device's symbolic link. Name that missing flag (symbolic name or its value).*

Some background first:
- A driver exposes a **device object** (here `\Device\BiosToolCommonDriver`). User programs open it through a symbolic link such as `\\.\BiosToolCommonDriver`.
- The device can carry a **DACL** (access list) saying who may open it.
- **The catch:** by default, Windows checks that DACL only when you open the device name *exactly*. If you open `\\.\BiosToolCommonDriver\anything` (with an extra path after it), Windows passes the open to the driver *without* checking the DACL, unless the device was created with **`FILE_DEVICE_SECURE_OPEN`** (`0x100`).

So I needed to see how the driver creates its device. First, the driver itself:

```bash
grep -i "BiosToolCommonDriver" work/windows.filescan.txt
#   0x9387c858a6f0  \ProgramData\AMD\calib\BiosToolCommonDriver.sys
vol -f $M -o work/files windows.dumpfiles --virtaddr 0x9387c858a6f0
cp work/files/file.0x9387c858a6f0.*.DataSectionObject.BiosToolCommonDriver.sys.dat work/BiosToolCommonDriver.sys
file work/BiosToolCommonDriver.sys
#   PE32+ executable for MS Windows (native), x86-64   <- a kernel driver
```

It imports `IoCreateDevice`, `IoCreateSymbolicLink`, `MmMapIoSpace` and others. In `DriverEntry`, just before `IoCreateSymbolicLink`, there's a call to a helper at `0x14000706c`. That's `IoCreateDeviceSecure` (WdmlibIoCreateDeviceSecure), a version of `IoCreateDevice` that also takes an SDDL permission string. This script finds that call and prints its arguments:

```python
#!/usr/bin/env python3
# q5_createdevice.py - show the arguments BiosToolCommonDriver.sys passes when it creates its device object.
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
```

```
$ python3 q5_createdevice.py work/BiosToolCommonDriver.sys
call 0x14000706c (IoCreateDeviceSecure) at 0x1400017be, argument setup:
  0x140001777: call   qword ptr [rip + 0x290b]
  0x14000177d: lea    rax, [rip + 0x3aac]
  0x140001784: mov    qword ptr [rsp + 0x40], rax
  0x140001789: mov    qword ptr [rsp + 0x38], 0
  0x140001792: lea    rax, [rsp + 0x68]
  0x140001797: mov    qword ptr [rsp + 0x30], rax
  0x14000179c: mov    byte ptr [rsp + 0x28], 1
  0x1400017a1: mov    dword ptr [rsp + 0x20], 0
  0x1400017a9: mov    r9d, 0x22
  0x1400017af: lea    r8, [rsp + 0x58]
  0x1400017b4: xor    edx, edx
  0x1400017b6: mov    rcx, qword ptr [rsp + 0xa0]
  0x1400017be: call   0x14000706c

DeviceName  : \Device\BiosToolCommonDriver
SDDL (DACL) : D:P(A;;GA;;;SY)(A;;GA;;;BA)
DeviceCharacteristics (5th arg, [rsp+0x20]) = 0x0
FILE_DEVICE_SECURE_OPEN (0x100) set? False
```

On x64 Windows, the first 4 arguments go in `rcx, rdx, r8, r9`. The 5th and later go on the stack at `[rsp+0x20]`, `[rsp+0x28]` and so on. Matching that against the function's parameters:

```c
IoCreateDeviceSecure(
    DriverObject,
    0,                                   // DeviceExtensionSize
    L"\\Device\\BiosToolCommonDriver",   // DeviceName
    FILE_DEVICE_UNKNOWN,                 // 0x22
    0,                                   // DeviceCharacteristics  <-- no flags at all
    TRUE,                                // Exclusive
    L"D:P(A;;GA;;;SY)(A;;GA;;;BA)",      // DACL: only SYSTEM and Administrators
    NULL, &DeviceObject);
```

- The SDDL restricts access to SYSTEM (`SY`) and Administrators (`BA`), so the author *intended* the device to be locked down.
- But `DeviceCharacteristics = 0` means `FILE_DEVICE_SECURE_OPEN` isn't set. Opening `\\.\BiosToolCommonDriver\x` skips that DACL check, so a normal user can open the driver. That's how this "admin-only" physical-memory driver becomes reachable.

In Ghidra the same thing is visible straight in the decompiler: `FUN_14000706c(param_1, 0, &devName, 0x22, 0, 1, &sddl, 0, &devObj)`. The 5th argument, `0`, is the characteristics value.

**Answer:** `FILE_DEVICE_SECURE_OPEN` (`0x100`)

---

## Q6: `_EPROCESS` of the hidden process

Two ways of listing processes:
- `windows.pslist` walks the kernel's `ActiveProcessLinks` list, the same list Task Manager uses.
- `windows.psscan` scans all of memory for `_EPROCESS` structures by their pool tag.

If a process was **unlinked** from the list (DKOM), only `psscan` still sees it. So I diffed the two:

```python
#!/usr/bin/env python3
# q6_hidden.py - processes that psscan finds (pool-tag scan) but pslist doesn't (ActiveProcessLinks walk)
#                = processes that were unlinked (DKOM) to hide them.
#   vol -f $M windows.pslist > work/windows.pslist.txt
#   vol -f $M windows.psscan > work/windows.psscan.txt
import csv

def load(path):
    rows = {}
    with open(path) as f:
        lines = [l for l in f if l.count("\t") > 5]           # skip the banner lines
    for r in csv.DictReader(lines, delimiter="\t"):
        rows[r["PID"]] = r
    return rows

pslist = load("work/windows.pslist.txt")
psscan = load("work/windows.psscan.txt")
for pid, r in psscan.items():
    if pid not in pslist and r["ExitTime"] == "N/A":           # still running, but not in the list
        print(f"HIDDEN -> PID {pid}  PPID {r['PPID']}  {r['ImageFileName']}  "
              f"_EPROCESS {r['Offset(V)']}  created {r['CreateTime']}")
```

```
$ python3 q6_hidden.py
HIDDEN -> PID 7592  PPID 7908  cmd.exe  _EPROCESS 0x9387c9f330c0  created 2026-12-09 13:02:07.000000 UTC
```

It's the `cmd.exe` spawned by the `rundll32` stage (PPID 7908), one second after it started. Volatility prints kernel addresses in a short 48-bit form (`0x9387...`), and the server accepts that form.

**Answer:** `0x9387c9f330c0`

---

## Q7: Whose token does the hidden process hold?

`_EPROCESS.Token` is an `EX_FAST_REF`: a pointer to the process's `_TOKEN` object, with the low 4 bits used as a reference counter. Two processes should never point at the same `_TOKEN`. If they do, one of them had its token pointer overwritten ("token stealing"). This volshell script masks the low bits and groups processes by token:

```python
# q7_tokens.py (volshell) - which process does the hidden cmd.exe share its token with?
# run: volshell -f $M -w --script q7_tokens.py --script-only
from collections import defaultdict
from volatility3.plugins.windows import pslist, psscan

kernel = self.config["kernel"]
procs = {}
for p in pslist.PsList.list_processes(self.context, kernel):
    procs[int(p.vol.offset)] = p
for p in psscan.PsScan.scan_processes(self.context, kernel):       # + the hidden one
    procs.setdefault(int(p.vol.offset), p)

by_token = defaultdict(list)
for off, p in procs.items():
    try:
        tok = int(p.Token.Value) & ~0xF
        name = p.ImageFileName.cast("string", max_length=15, errors="replace")
        by_token[tok].append((int(p.UniqueProcessId), name, hex(off)))
    except Exception:
        pass

for tok, owners in by_token.items():
    pids = {o[0] for o in owners}
    if len(pids) > 1 or pids & {7592, 7908}:       # shared tokens + the suspicious processes
        print(f"_TOKEN {tok:#x} -> {owners}")
```

```
$ volshell -f $M -w --script q7_tokens.py --script-only
_TOKEN 0xffffdf0ba9dd2920 -> [(832, 'lsass.exe', '0x9387c7598080'), (7592, 'cmd.exe', '0x9387c9f330c0')]
_TOKEN 0xffffdf0bae0bb060 -> [(7908, 'rundll32.exe', '0x9387ca2ab080')]
```

The hidden `cmd.exe` points at **the same `_TOKEN` object as lsass.exe**, so it runs with lsass's SYSTEM privileges.

**Answer:** `lsass.exe`

---

## Q8: The driver's DEVICE_OBJECT and its SecurityDescriptor

First, the driver object:

```bash
vol -f $M windows.driverscan | grep -iE "Offset|BiosTool"
```
```
Offset          Start           Size    Service Key           Driver Name           Name
0x9387c9826e20  0xf801241a0000  0xc000  BiosToolCommonDriver  BiosToolCommonDriver  \Driver\BiosToolCommonDriver
```

`_DRIVER_OBJECT.DeviceObject` points to the first device the driver created, and each `_DEVICE_OBJECT` has a `SecurityDescriptor` field. This volshell script walks them:

```python
# q8_devobj.py (volshell) - DEVICE_OBJECT of BiosToolCommonDriver and its SecurityDescriptor pointer.
# run: volshell -f $M -w --script q8_devobj.py --script-only
DRIVER_OBJECT = 0x9387c9826e20               # from windows.driverscan

kernel = self.config["kernel"]
k = self.context.modules[kernel]
nt = k.symbol_table_name
drv = self.context.object(nt + "!_DRIVER_OBJECT", layer_name=k.layer_name, offset=DRIVER_OBJECT)
print("Driver:", drv.DriverName.get_string(), " DriverStart:", hex(drv.DriverStart))

dev = drv.DeviceObject                       # first device in the driver's device list
while dev and int(dev):
    d = dev.dereference()
    print(f"DEVICE_OBJECT      {int(dev) & 0xffffffffffff:#x}")
    print(f"  DeviceType       {int(d.DeviceType):#x}   Characteristics {int(d.Characteristics):#x}")
    print(f"  SecurityDescriptor {int(d.SecurityDescriptor):#x}  (48-bit: {int(d.SecurityDescriptor) & 0xffffffffffff:#x})")
    dev = d.NextDevice
```

```
$ volshell -f $M -w --script q8_devobj.py --script-only
Driver: \Driver\BiosToolCommonDriver  DriverStart: 0xf801241a0000
DEVICE_OBJECT      0x9387c9217e10
  DeviceType       0x22   Characteristics 0x0
  SecurityDescriptor 0xdf0ba64fe660  (48-bit: 0xdf0ba64fe660)
```

`Characteristics 0x0` in live memory matches what I found in the code for Q5. The answer is the two pointers joined with `_`.

**Answer:** `0x9387c9217e10_0xdf0ba64fe660`

---

## Q9: The IOCTL that writes physical memory

> *[9/11] Which IOCTL in that driver performs the physical memory write used for the token swap? Give it in hex.*

User programs talk to a driver with `DeviceIoControl(handle, IOCTL_CODE, ...)`. The driver handles those requests in its `IRP_MJ_DEVICE_CONTROL` routine (`MajorFunction[0xe]`), which is usually a big `switch` on the IOCTL code. My plan:
1. Find the dispatch routine from `DriverEntry`.
2. Read the switch: IOCTL code → handler.
3. In each handler, look for `MmMapIoSpace` (maps a **physical** address into kernel virtual memory) followed by a memcpy (`rep movsb`), and check which way the copy goes.

```python
#!/usr/bin/env python3
# q9_ioctl.py - find which IOCTL of BiosToolCommonDriver.sys writes to physical memory.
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
```

```
$ python3 q9_ioctl.py work/BiosToolCommonDriver.sys
[*] IRP_MJ_DEVICE_CONTROL dispatch = 0x140001390

[+] IOCTL 0x222030 -> handler 0x1400031a0  calls: MmMapIoSpace, MmUnmapIoSpace
    => WRITE: copies user buffer -> mapped physical page
    0x140003283: mov      rcx, qword ptr [rsp + 0x30]
    0x140003288: call     qword ptr [rip + 0xdf2]   ; MmMapIoSpace
    0x1400032a2: mov      rcx, qword ptr [rsp + 0x28]
    0x1400032a7: mov      rdi, qword ptr [rsp + 0x50]
    0x1400032ac: mov      rsi, qword ptr [rcx + 8]
    0x1400032b2: rep movsb byte ptr [rdi], byte ptr [rsi]
    0x1400032c2: call     qword ptr [rip + 0xd88]   ; MmUnmapIoSpace

[+] IOCTL 0x222038 -> handler 0x140001db0  calls: MmMapIoSpace
    => no memcpy - only maps the page
    0x140001e70: call     qword ptr [rip + 0x220a]   ; MmMapIoSpace
```

The switch has 18 IOCTLs (`0x222004`–`0x222048`), and only two of them touch `MmMapIoSpace`. In the `0x222030` handler, the input buffer is `{ u32 size; u64 user_ptr (+8); u64 physical_address (+0x10) }`:
- `MmMapIoSpace(physical_address, size)` maps the physical page, and the result is stored in `[rsp+0x50]`.
- `rdi` (memcpy **destination**) = `[rsp+0x50]`, the mapped physical page.
- `rsi` (memcpy **source**) = `[rcx+8]`, the pointer the user supplied.

So it copies user data **into physical memory**: an arbitrary physical write.

**Answer:** `0x222030`

---

## Q10: Physical address of the 8 overwritten bytes

> *[10/11] The overwrite of the hidden process was performed through the driver's physical-memory primitive, so its virtual address had to be translated first. Give the physical address of the exact 8 bytes that were overwritten.*

The 8 bytes that were overwritten are the hidden `cmd.exe`'s `_EPROCESS.Token` field (Q7). The driver only writes **physical** memory, so the attacker had to translate `EPROCESS + Token offset` through the page tables first. I did the same translation in volshell:

```python
# q10_tokphys.py (volshell) - physical address of the 8 bytes that were overwritten = hidden cmd.exe's _EPROCESS.Token
# run: volshell -f $M -w --script q10_tokphys.py --script-only
EPROCESS = 0x9387c9f330c0                    # hidden cmd.exe (Q6)

kernel = self.config["kernel"]
k = self.context.modules[kernel]
nt = k.symbol_table_name
tok_off = self.context.symbol_space.get_type(nt + "!_EPROCESS").relative_child_offset("Token")
va = EPROCESS + tok_off
pa, _ = self.context.layers[k.layer_name].translate(va)          # walk the page tables
ep = self.context.object(nt + "!_EPROCESS", layer_name=k.layer_name, offset=EPROCESS)

print(f"_EPROCESS.Token offset : {tok_off:#x}")
print(f"Token virtual address  : {va:#x}")
print(f"Token physical address : {pa:#x}")
print(f"Token value (EX_FAST_REF): {int(ep.Token.Value):#x}")
print("raw 8 bytes at that PA :", self.context.layers["memory_layer"].read(pa, 8).hex())
```

```
$ volshell -f $M -w --script q10_tokphys.py --script-only
_EPROCESS.Token offset : 0x248
Token virtual address  : 0x9387c9f33308
Token physical address : 0x31657308
Token value (EX_FAST_REF): 0xffffdf0ba9dd292b
raw 8 bytes at that PA : 2b29dda90bdfffff
```

The 8 bytes at physical `0x31657308` are `0xffffdf0ba9dd292b`. That's lsass's `_TOKEN` pointer from Q7 (`0xffffdf0ba9dd2920`) with a reference count of `0xb` in the low bits, exactly the value the attacker wrote there.

**Answer:** `0x31657308`

---

## Q11: The cleared callback slot

> *[11/11] Process-creation events stop partway through the incident even though the monitoring driver is still loaded and running. The attacker removed a notify routine by clearing one slot in a kernel callback array. Give the index of that now-empty slot.*

Drivers that want to know when a process starts (EDRs, Sysmon, Defender) register with `PsSetCreateProcessNotifyRoutine`. The kernel stores those callbacks in the array `nt!PspCreateProcessNotifyRoutine`, which has 64 `EX_CALLBACK` slots. Each non-empty slot points (low 4 bits masked) to a block whose `Function` field (at `+8`) is the callback. Registration fills slots from 0 upward, so a **gap** in the middle means a slot was wiped. This script dumps the array and names the driver behind each callback:

```python
# q11_notify.py (volshell) - dump nt!PspCreateProcessNotifyRoutine (array of EX_CALLBACK slots) and find the gap.
# run: volshell -f $M -w --script q11_notify.py --script-only
from volatility3.plugins.windows import modules as modmod

kernel = self.config["kernel"]
k = self.context.modules[kernel]
layer = self.context.layers[k.layer_name]
mods = [(int(m.DllBase) & 0xffffffffffff, int(m.SizeOfImage), m.BaseDllName.get_string())
        for m in modmod.Modules.list_modules(self.context, kernel)]

def owner(addr):
    addr &= 0xffffffffffff
    for b, s, n in mods:
        if b <= addr < b + s:
            return f"{n}+{addr - b:#x}"
    return "?"

base = k.get_absolute_symbol_address("PspCreateProcessNotifyRoutine")
print(f"PspCreateProcessNotifyRoutine @ {base:#x}")
for i in range(16):
    raw = int.from_bytes(layer.read(base + 8 * i, 8), "little")
    if raw == 0:
        print(f"  slot {i:2}: EMPTY")
        continue
    block = raw & ~0xF                                   # EX_CALLBACK -> EX_CALLBACK_ROUTINE_BLOCK
    fn = int.from_bytes(layer.read(block + 8, 8), "little")   # .Function
    print(f"  slot {i:2}: {owner(fn)}")
```

```
$ volshell -f $M -w --script q11_notify.py --script-only
PspCreateProcessNotifyRoutine @ 0xf80196706000
  slot  0: cng.sys+0x1a4b0
  slot  1: WdFilter.sys+0x6a150
  slot  2: ksecdd.sys+0x2b5c0
  slot  3: dxgkrnl.sys+0x24df0
  slot  4: tcpip.sys+0x3920
  slot  5: EMPTY
  slot  6: iorate.sys+0xf710
  slot  7: CI.dll+0x9cfc0
  slot  8: UCPD.sys+0x6ef0
  slot  9: appid.sys+0x227b0
  slot 10: peauth.sys+0x42170
  slot 11: wtd.sys+0x1b80
  slot 12: KslD.sys+0xa100
  slot 13: EMPTY
  slot 14: EMPTY
  slot 15: EMPTY
```

Slots 0–4 and 6–12 are filled and only **slot 5** is empty, a hole in the middle of the array. `vol -f $M windows.modules` shows `SysmonDrv.sys` is loaded, but it doesn't own any of the remaining slots. It's most likely the "monitoring driver" whose callback was wiped.

**Answer:** `5`

---

## Getting the flag

All 11 answers, in order:

```
https://scene404.to/releases/gta6-pc-b2026
0x6b19513d
BGInfo.exe
rundll32.exe,amdfwtk.dll,AMDFirmwareInit
FILE_DEVICE_SECURE_OPEN
0x9387c9f330c0
lsass.exe
0x9387c9217e10_0xdf0ba64fe660
0x222030
0x31657308
5
```

You can paste them into `ncat --ssl vicecity.challsa.nitectf.com 1337` one by one, or send them with this small script:

```python
#!/usr/bin/env python3
# solve.py - send answers.txt (one answer per line) to the quiz and print the transcript
import socket, ssl, sys
HOST, PORT = "vicecity.challsa.nitectf.com", 1337
answers = [l.rstrip("\n") for l in open(sys.argv[1]) if l.strip()]
ctx = ssl.create_default_context()
s = ctx.wrap_socket(socket.create_connection((HOST, PORT), timeout=10), server_hostname=HOST)

def recv_until_prompt():
    buf = b""
    while True:
        try:
            d = s.recv(4096)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
        if buf.rstrip().endswith(b">"):
            break
    return buf.decode(errors="replace")

print(recv_until_prompt(), end="")
for a in answers:
    print(a)
    s.sendall(a.encode() + b"\n")
    print(recv_until_prompt(), end="")
```

```bash
python3 solve.py answers.txt
```

![flag](images/09_flag.png)

## Flag

```
nite{4ll_y0u_h4d_7o_w45_g37_0n_7h3_d4mn_7r41n_CJ}
```
