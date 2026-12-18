/* G2a line 6, N3 (lane_2_g2a_code.md, "For P1b"): the two kernel facts the
 * bridge relay's placement rests on, read the way derm reads them, as a
 * person's process against another user's process. Built by CI on macOS
 * into the bundle the Mac runner's g2a-bridge step fetches; run by that
 * step as root before tests 6 to 12, on Tony's Mac with SIP on
 * (macos27_impact.md L1 and L2: "SIP on: NF").
 *
 *   bridge-facts <person> <other>
 *
 * Root binds a socket in a folder of its own; a listener process drops to
 * <person> (the relay's side) and accepts; a connector process drops to
 * <other> (a chat's side) and connects. The listener reads, as derm does:
 *   L1  LOCAL_PEERCRED's uid (derm-core peer.rs `peer`), LOCAL_PEERPID, and
 *       LOCAL_PEERTOKEN (0x006, 32 bytes, pid at word 5 and pid version at
 *       word 7: derm-core peer.rs `token`), twice, the same both times;
 *   L2  kern.proc.pid.<connector> (CTL_KERN, KERN_PROC, KERN_PROC_PID),
 *       its kp_eproc.e_ppid (derm-core kinfo.rs `read`).
 * Each must name the connector, its uid and its parent; otherwise the
 * relay would place no hook as the chat's own, and every hook is refused
 * (fail closed). Prints "facts: ..." lines, no secret, and last
 * "facts: exit <0|1>". */
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/ucred.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define SOL_LOCAL_ 0
#define LOCAL_PEERCRED_ 0x001
#define LOCAL_PEERPID_ 0x002
#define LOCAL_PEERTOKEN_ 0x006

static int drop(const char *name) {
	struct passwd *pw = getpwnam(name);
	if (!pw) return -1;
	if (initgroups(pw->pw_name, (int)pw->pw_gid) != 0) return -1;
	if (setgid(pw->pw_gid) != 0) return -1;
	if (setuid(pw->pw_uid) != 0) return -1;
	return (getuid() == pw->pw_uid && geteuid() == pw->pw_uid) ? 0 : -1;
}

static int token(int fd, uint32_t *pid, uint32_t *ver) {
	uint32_t t[8] = {0};
	socklen_t len = sizeof t;
	if (getsockopt(fd, SOL_LOCAL_, LOCAL_PEERTOKEN_, t, &len) != 0) return errno ? errno : -1;
	if (len != sizeof t) return -2;
	*pid = t[5];
	*ver = t[7];
	return 0;
}

static int parent_of(pid_t pid, pid_t *ppid) {
	struct kinfo_proc k;
	size_t len = sizeof k;
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	memset(&k, 0, sizeof k);
	if (sysctl(mib, 4, &k, &len, NULL, 0) != 0) return errno ? errno : -1;
	if (len != sizeof k) return -2;
	*ppid = k.kp_eproc.e_ppid;
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 3) { printf("facts: usage: bridge-facts <person> <other>\nfacts: exit 1\n"); return 1; }
	if (geteuid() != 0) { printf("facts: run as root\nfacts: exit 1\n"); return 1; }
	/* getpwnam's answer is one static buffer: each uid is copied at once. */
	struct passwd *pw = getpwnam(argv[2]);
	if (!pw) { printf("facts: no user %s\nfacts: exit 1\n", argv[2]); return 1; }
	uid_t other_uid = pw->pw_uid;
	pw = getpwnam(argv[1]);
	if (!pw) { printf("facts: no user %s\nfacts: exit 1\n", argv[1]); return 1; }
	if (pw->pw_uid == other_uid) { printf("facts: the person and the other are the same user\nfacts: exit 1\n"); return 1; }
	setvbuf(stdout, NULL, _IONBF, 0);

	char dir[] = "/private/tmp/derm-facts.XXXXXX";
	if (!mkdtemp(dir)) { printf("facts: mkdtemp: %s\nfacts: exit 1\n", strerror(errno)); return 1; }
	chmod(dir, 0711);
	struct sockaddr_un sa;
	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	snprintf(sa.sun_path, sizeof sa.sun_path, "%s/s", dir);
	int ls = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 1) != 0) {
		printf("facts: socket: %s\nfacts: exit 1\n", strerror(errno));
		rmdir(dir);
		return 1;
	}
	chmod(sa.sun_path, 0777);
	int rp[2], go[2];
	if (pipe(rp) != 0 || pipe(go) != 0) { printf("facts: pipe\nfacts: exit 1\n"); return 1; }

	pid_t conn = fork();
	if (conn == 0) {
		/* The chat's side: connect, say one byte, wait for the listener. */
		close(ls); close(rp[0]); close(rp[1]); close(go[1]);
		if (drop(argv[2]) != 0) _exit(2);
		int c = socket(AF_UNIX, SOCK_STREAM, 0);
		if (c < 0 || connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) _exit(3);
		if (write(c, "x", 1) != 1) _exit(4);
		char b;
		(void)read(go[0], &b, 1);
		_exit(0);
	}
	pid_t lis = fork();
	if (lis == 0) {
		/* The relay's side, as the person. */
		close(rp[0]); close(go[0]); close(go[1]);
		FILE *o = fdopen(rp[1], "w");
		if (!o) _exit(2);
		if (drop(argv[1]) != 0) { fprintf(o, "facts: could not become %s\n", argv[1]); _exit(2); }
		int a = accept(ls, NULL, NULL);
		if (a < 0) { fprintf(o, "facts: accept: %s\n", strerror(errno)); _exit(2); }
		char b;
		if (read(a, &b, 1) != 1) { fprintf(o, "facts: read\n"); _exit(2); }
		struct xucred cr;
		socklen_t cl = sizeof cr;
		memset(&cr, 0, sizeof cr);
		int rc = getsockopt(a, SOL_LOCAL_, LOCAL_PEERCRED_, &cr, &cl);
		fprintf(o, "L1 peercred rc=%d uid=%u\n", rc == 0 ? 0 : errno, (unsigned)cr.cr_uid);
		pid_t pp_ = 0;
		socklen_t pl = sizeof pp_;
		rc = getsockopt(a, SOL_LOCAL_, LOCAL_PEERPID_, &pp_, &pl);
		fprintf(o, "L1 peerpid rc=%d pid=%d\n", rc == 0 ? 0 : errno, (int)pp_);
		uint32_t p1 = 0, v1 = 0, p2 = 0, v2 = 0;
		int t1 = token(a, &p1, &v1);
		pid_t par = 0;
		int k = parent_of((pid_t)p1, &par);
		int t2 = token(a, &p2, &v2);
		fprintf(o, "L1 token rc=%d pid=%u version=%u again rc=%d pid=%u version=%u\n", t1, p1, v1, t2, p2, v2);
		fprintf(o, "L2 kern.proc.pid rc=%d ppid=%d\n", k, (int)par);
		fclose(o);
		_exit(0);
	}
	close(rp[1]); close(go[0]); close(ls);
	char line[256];
	FILE *in = fdopen(rp[0], "r");
	unsigned cuid = 0, tpid = 0, tver = 0, tpid2 = 0, tver2 = 0;
	int crc = -1, prc = -1, ppid_ = 0, t1 = -1, t2 = -1, krc = -1, kpp = 0, got = 0;
	alarm(30);
	while (in && fgets(line, sizeof line, in)) {
		printf("facts: %s", line);
		if (sscanf(line, "L1 peercred rc=%d uid=%u", &crc, &cuid) == 2) got |= 1;
		if (sscanf(line, "L1 peerpid rc=%d pid=%d", &prc, &ppid_) == 2) got |= 2;
		if (sscanf(line, "L1 token rc=%d pid=%u version=%u again rc=%d pid=%u version=%u", &t1, &tpid, &tver, &t2, &tpid2, &tver2) == 6) got |= 4;
		if (sscanf(line, "L2 kern.proc.pid rc=%d ppid=%d", &krc, &kpp) == 2) got |= 8;
	}
	(void)write(go[1], "x", 1);
	int st = 0;
	waitpid(lis, &st, 0);
	waitpid(conn, &st, 0);
	unlink(sa.sun_path);
	rmdir(dir);
	pid_t me = getpid();
	int ok = 1;
#define CHECK(c, what) do { if (c) printf("facts: pass: %s\n", what); else { printf("facts: FAIL: %s\n", what); ok = 0; } } while (0)
	CHECK(got == 15, "the listener read all four");
	CHECK(crc == 0 && cuid == (unsigned)other_uid, "L1: LOCAL_PEERCRED gives the connector's uid");
	CHECK(prc == 0 && ppid_ == (int)conn, "L1: LOCAL_PEERPID gives the connector's pid");
	CHECK(t1 == 0 && tpid == (unsigned)conn, "L1: LOCAL_PEERTOKEN gives the connector's pid (word 5; derm reads word 7 as its pid version)");
	CHECK(t2 == 0 && tpid2 == tpid && tver2 == tver, "L1: LOCAL_PEERTOKEN gives the same pair after the walk");
	CHECK(krc == 0 && kpp == (int)me, "L2: kern.proc.pid gives another user's process's parent, without root");
	printf("facts: connector %d (uid %u), its parent %d\n", (int)conn, (unsigned)other_uid, (int)me);
	printf("facts: exit %d\n", ok ? 0 : 1);
	return ok ? 0 : 1;
}
