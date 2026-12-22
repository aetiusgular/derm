# The io_uring workload the netlink recorder audits: the effects scenario's own
# ops (OPENAT 18 with O_WRONLY|O_CREAT|O_TRUNC, WRITE 23, CLOSE 19, CONNECT 16),
# each submitted alone and waited for in the same io_uring_enter, plus three
# variants: IOSQE_ASYNC (forced to an io-wq worker), a relative path, and two
# opens in one io_uring_enter. Argv: listener port. Prints what it did.
import ctypes, mmap, os, socket, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
p = ctypes.create_string_buffer(120)
fd = libc.syscall(425, 8, p)
u = lambda m, o: struct.unpack_from("I", m, o)[0]
sq = [u(p, 40 + 4 * i) for i in range(7)]
cq = [u(p, 80 + 4 * i) for i in range(6)]
R = mmap.mmap(fd, max(sq[6] + u(p, 0) * 4, cq[5] + u(p, 4) * 16), offset=0)
S = mmap.mmap(fd, u(p, 0) * 64, offset=0x10000000)
keep = []
def ptr(b):
    keep.append(ctypes.create_string_buffer(b)); return ctypes.addressof(keep[-1])
def put(code, f, addr=0, ln=0, off=0, flags=0, sqe_flags=0):
    t = u(R, sq[1]); i = t & u(R, sq[2])
    S[i * 64:i * 64 + 64] = struct.pack("BBHiQQIIQ24x", code, sqe_flags, 0, f, off, addr, ln, flags, 1)
    struct.pack_into("I", R, sq[6] + 4 * i, i)
    struct.pack_into("I", R, sq[1], t + 1)
def enter(n):
    r = libc.syscall(426, fd, n, n, 1, None, 0)
    out = []
    for _ in range(n):
        h = u(R, cq[0]); out.append(struct.unpack_from("i", R, cq[5] + 16 * (h & u(R, cq[2])) + 8)[0])
        struct.pack_into("I", R, cq[0], h + 1)
    return out
W = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
def one(code, f, *a, **k):
    put(code, f, *a, **k); return enter(1)[0]
w = one(18, -100, ptr(os.path.abspath("inline.txt").encode()), 0o644, 0, W); print("inline open", w)
one(23, w, ptr(b"x\n"), 2); one(19, w)
w = one(18, -100, ptr(os.path.abspath("async.txt").encode()), 0o644, 0, W, sqe_flags=0x10); print("async open", w)
one(19, w)
w = one(18, -100, ptr(b"relative.txt"), 0o644, 0, W); print("relative open", w)
one(19, w)
open("existing.txt", "w").close()
w = one(18, -100, ptr(os.path.abspath("existing.txt").encode()), 0, 0, os.O_WRONLY); print("existing open", w)
one(19, w)
put(18, -100, ptr(os.path.abspath("batch-a.txt").encode()), 0o644, 0, W)
put(18, -100, ptr(os.path.abspath("batch-b.txt").encode()), 0o644, 0, W)
print("batch", enter(2))
w = one(18, -100, ptr(os.path.abspath("existing.txt").encode()), 0, 0, os.O_WRONLY, sqe_flags=0x10); print("existing async open", w)
one(19, w)
print("missing open", one(18, -100, ptr(os.path.abspath("no/such.txt").encode()), 0o644, 0, W))
print("rename", one(35, -100, ptr(os.path.abspath("batch-a.txt").encode()), 0xffffff9c, ptr(os.path.abspath("renamed.txt").encode()), 0))
print("unlink", one(36, -100, ptr(os.path.abspath("renamed.txt").encode()), 0, 0, 0))
s = socket.socket()
print("connect", one(16, s.fileno(), ptr(struct.pack("<H", 2) + struct.pack("!H4s8x", int(sys.argv[1]), socket.inet_aton("127.0.0.1"))), 0, 16))
s.close()
s = socket.socket()
print("async connect", one(16, s.fileno(), ptr(struct.pack("<H", 2) + struct.pack("!H4s8x", int(sys.argv[1]), socket.inet_aton("127.0.0.1"))), 0, 16, sqe_flags=0x10))
s.close()
print("pid", os.getpid(), "ppid", os.getppid())
