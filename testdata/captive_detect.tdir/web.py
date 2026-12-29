# the web server of the test page: web.py PORT. Each request is a line in
# requests.log; the answer is the one that the file mode names. Every answer
# has the word MARKER in it, which must not get into the log of unbound.
import socket, struct, sys, threading, time

def answer(c, mode):
    ok = b"HTTP/1.1 200 OK\r\nX: MARKER\r\n"
    if mode == "success":
        c.sendall(ok + b"Content-Length: 14\r\n\r\nMARKER Success")
    elif mode == "chunked":
        for part in (ok + b"Transfer-Encoding: chunked\r\n\r\n",
                b"a\r\nMARKER Suc\r\n", b"4\r\ncess\r\n", b"0\r\n\r\n"):
            c.sendall(part)
            time.sleep(0.05)
    elif mode == "redirect":
        # the headers do not end: the status line is enough
        c.sendall(b"HTTP/1.1 302 MARKER\r\nLocation: "
            b"http://127.0.0.1/MARKER\r\n")
        c.recv(1)
    elif mode == "511":
        c.sendall(b"HTTP/1.1 511 MARKER\r\nContent-Length: 6\r\n\r\nMARKER")
    elif mode == "other":
        c.sendall(ok + b"Content-Length: 12\r\n\r\nMARKER login")
    elif mode == "empty":
        c.sendall(ok + b"\r\n")
    elif mode == "big":
        c.sendall(ok + b"Content-Length: 40000\r\n\r\n" + b"MARKER.." * 5000)
    elif mode == "404":
        c.sendall(b"HTTP/1.1 404 MARKER\r\nContent-Length: 0\r\n\r\n")
    elif mode == "503":
        c.sendall(b"HTTP/1.1 503 MARKER\r\nContent-Length: 0\r\n\r\n")
    elif mode == "hang":
        c.recv(1)
    elif mode == "reset":
        # no length: closed here would be the whole page, a reset is not
        c.sendall(ok + b"\r\nMARKER")
        time.sleep(0.1)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
            struct.pack("ii", 1, 0))
    elif mode == "cutoff":
        c.sendall(ok + b"Content-Length: 500\r\n\r\nMARKER")
    elif mode == "slow":
        for b in ok + b"Content-Length: 7\r\n\r\nSuccess":
            c.sendall(bytes([b]))
            time.sleep(0.2)

def serve(c):
    try:
        req = b""
        while b"\r\n\r\n" not in req:
            d = c.recv(4096)
            if not d:
                break
            req += d
        mode = open("mode").read().strip()
        with open("requests.log", "a") as f:
            f.write(mode + " " + req.decode().replace("\r\n", "|") + "\n")
        answer(c, mode)
    except OSError:
        pass
    c.close()

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.listen(16)
print("web server up", flush=True)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
