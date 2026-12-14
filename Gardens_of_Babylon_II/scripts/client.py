import socket, ssl, re, sys, time

HOST = "thegardensofbabylonii.challsa.nitectf.com"
PORT = 1337
ANSI = re.compile(rb"\x1b\[[0-9;]*m")


class Conn:
    def __init__(self):
        ctx = ssl.create_default_context()
        raw = socket.create_connection((HOST, PORT), timeout=30)
        self.s = ctx.wrap_socket(raw, server_hostname=HOST)
        self.buf = b""
        self.recv_until(b"Type HELP.\n")

    def recv_until(self, tok, timeout=30):
        end = time.time() + timeout
        while tok not in self.buf:
            self.s.settimeout(max(0.1, end - time.time()))
            d = self.s.recv(65536)
            if not d:
                raise EOFError(self.buf[-500:])
            self.buf += d
        i = self.buf.index(tok) + len(tok)
        out, self.buf = self.buf[:i], self.buf[i:]
        return ANSI.sub(b"", out)

    def recv_line(self, timeout=30):
        return self.recv_until(b"\n", timeout).decode(errors="replace").rstrip("\n")

    def send(self, line):
        self.s.sendall(line.encode() + b"\n")

    def practice(self, seed):
        self.send(f"PRACTICE {seed}")
        while True:
            l = self.recv_line()
            if l.startswith("FW "):
                return bytes.fromhex(l.split()[1])

    def check(self, seed, key):
        self.send(f"CHECK {seed} {key}")
        return self.recv_line()


if __name__ == "__main__":
    c = Conn()
    a, b = int(sys.argv[1]), int(sys.argv[2])
    with open(sys.argv[3], "a") as f:
        for s in range(a, b):
            fw = c.practice(s)
            f.write(f"{s} {fw.hex()}\n")
            f.flush()
