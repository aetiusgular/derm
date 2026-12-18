# Minimal audit netlink client after lane PC's (unix_connect_netlink.py):
# records the kernel's own records for io_uring ops (telemetry T6, rules
# 9.12). Root only, cloud workspace only, never on a person's machine. Adds
# two io_uring-filter rules (AUDIT_FILTER_URING_EXIT 0x07): ops openat (18),
# openat2 (28), renameat (35), unlinkat (36), symlinkat (38) and linkat (39)
# keyed derm_write, connect (16) keyed derm_net, the ops
# derm's rules file names; prints each record as auditd's RAW format writes
# it, then removes the rules and turns audit off again.
import os, socket, struct, sys, time, threading, subprocess
NETLINK_AUDIT=9
AUDIT_SET=1001; AUDIT_ADD_RULE=1011; AUDIT_DEL_RULE=1012
NAMES={1300:"SYSCALL",1306:"SOCKADDR",1320:"EOE",1302:"PATH",1307:"CWD",1327:"PROCTITLE",1336:"URINGOP"}
def nlmsg(t, payload, flags=0x5):
    return struct.pack("=IHHII", 16+len(payload), t, flags, 1, 0)+payload
def status(enabled, pid):
    return struct.pack("=11I", 1|4, enabled, 1, pid, 0, 0, 0, 0, 0, 0, 0)
def rule(ops, key):
    key=key.encode()
    mask=[0]*64
    for op in ops: mask[op//32]|=1<<(op%32)
    fields=[0]*64; values=[0]*64; flags=[0]*64
    fields[0]=210; values[0]=len(key); flags[0]=0x40000000    # filterkey
    return struct.pack("=III",0x07,2,1)+struct.pack("=64I",*mask)+struct.pack("=64I",*fields)+struct.pack("=64I",*values)+struct.pack("=64I",*flags)+struct.pack("=I",len(key))+key
RULES=[rule([18,28,35,36,38,39],"derm_write"), rule([16],"derm_net")]
s=socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
s.bind((0,0))
s.send(nlmsg(AUDIT_SET, status(1, os.getpid())))
for r in RULES: s.send(nlmsg(AUDIT_ADD_RULE, r))
out=[]; stop=False
def reader():
    s.settimeout(0.5)
    while not stop:
        try: data=s.recv(65536)
        except socket.timeout: continue
        ln,t,fl,seq,pid=struct.unpack_from("=IHHII",data,0)
        payload=data[16:]
        if t>=1300:
            out.append("type=%s msg=%s"%(NAMES.get(t,"UNKNOWN[%d]"%t), payload.rstrip(b"\0").decode("latin1")))
        elif t==2:
            err=struct.unpack_from("=i",payload,0)[0]
            if err: out.append("# netlink error %d"%err)
th=threading.Thread(target=reader); th.start()
time.sleep(0.5)
lst=socket.socket(); lst.bind(("127.0.0.1",0)); lst.listen(4)
r=subprocess.run([sys.executable,"-I",os.path.join(os.path.dirname(os.path.abspath(__file__)),"uring_ops.py"),str(lst.getsockname()[1])],capture_output=True,text=True)
time.sleep(1.5)
stop=True; th.join()
for r_ in RULES: s.send(nlmsg(AUDIT_DEL_RULE, r_))
s.send(nlmsg(AUDIT_SET, status(0, 0)))
time.sleep(0.2)
sys.stderr.write(r.stdout+r.stderr)
print("\n".join(out))
