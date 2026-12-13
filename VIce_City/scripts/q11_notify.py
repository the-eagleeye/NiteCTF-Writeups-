# Q11 (volshell) - dump nt!PspCreateProcessNotifyRoutine (array of EX_CALLBACK slots) and find the gap.
# run: volshell -f $M -w --script writeup/scripts/q11_notify.py --script-only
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
