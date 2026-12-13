#!/usr/bin/env python3
"""Send the answers listed in answers.txt (one per line) to the remote, print the transcript."""
import socket, ssl, sys, time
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
