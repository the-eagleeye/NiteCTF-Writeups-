# Q10 (volshell) - physical address of the 8 bytes that were overwritten = hidden cmd.exe's _EPROCESS.Token
# run: volshell -f $M -w --script writeup/scripts/q10_tokphys.py --script-only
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
