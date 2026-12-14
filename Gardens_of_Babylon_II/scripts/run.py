"""Connect to the service, issue RUN, solve the 6 firmware instances, print the flag."""
import os
import sys, time, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client import Conn
from solver import solve

c = Conn()
c.send("RUN")
while True:
    line = c.recv_line(timeout=60)
    if line.startswith("FW "):
        t = time.time()
        res = solve(bytes.fromhex(line.split()[1]))
        key = next((k.decode() for k, sem, e in res or [] if k.startswith(b"n26{") and k.endswith(b"}")), None)
        print("solved in %.2fs -> %s" % (time.time() - t, key))
        c.send(key or "A" * 32)
    else:
        print(line)
    if "nite{" in line:
        print("FLAG", re.search(r"nite\{[^}]*\}", line).group(0))
        break
