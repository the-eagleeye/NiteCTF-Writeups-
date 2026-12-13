# Q7 (volshell) - which process does the hidden cmd.exe share its token with?
# _EPROCESS.Token is an EX_FAST_REF: pointer to the _TOKEN object, low 4 bits = ref count -> mask them.
# run: volshell -f $M -w --script writeup/scripts/q7_tokens.py --script-only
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
