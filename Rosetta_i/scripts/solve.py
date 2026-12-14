#!/usr/bin/env python3
"""rosetta i (niteCTF 2026) - find the rogue automount entries in the LDAP exports.
usage: python3 -I solve.py path/to/ldap_logs/
"""
import glob, re, sys

D = sys.argv[1] if len(sys.argv) > 1 else "ldap_logs/"


def entries(path):
    """RFC 2849: a line starting with ONE space continues the previous line."""
    text = open(path, encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
    text = re.sub(r"\n ", "", text)                       # unfold
    for block in text.split("\n\n"):
        e = {}
        for line in block.splitlines():
            if line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            e.setdefault(k.strip(), []).append(v.lstrip(": ").strip())
        if "dn" in e:
            yield e


seen = {}
for f in sorted(glob.glob(D + "*.ldif")):
    for e in entries(f):
        seen[e["dn"][0]] = e

print(f"{len(seen)} unique entries")
rogue = [e for e in seen.values()
         if e.get("modifiersName", ["cn=admin"])[0].split(",")[0] != "cn=admin"]
for e in rogue:
    print("\n".join(f"  {k}: {v[0]}" for k, v in e.items()
                    if k in ("dn", "automountKey", "automountInformation",
                             "creatorsName", "modifiersName", "modifyTimestamp")), "\n")

actor = rogue[0]["modifiersName"][0].split(",")[0].split("=")[1]          # uid=m.ortiz -> m.ortiz
trav = next(e for e in rogue if "/.." in e["automountInformation"][0])     # the entry with ../ in fstype
key = trav["automountKey"][0]
fstype = re.search(r"-fstype=([^,\s]+)", trav["automountInformation"][0]).group(1)
ts = trav["modifyTimestamp"][0]
print(f"nite{{{actor}_{key}_CVE-2026-84568_{ts}_{fstype}}}")
