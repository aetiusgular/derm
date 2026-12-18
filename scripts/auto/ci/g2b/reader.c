/* G2b PA-16, CI only (from probe/g2b-chat-r2's g2b_reader2.c, PR-14b): a
 * Mach-O stand-in at the harness program's path, so the process-path the
 * profile names is its own.
 *   reader            as the harness: spawns itself with argv0 "rg" (Claude
 *                     Code 2.1.322's Grep and Glob shape), then has /bin/sh
 *                     exec it (a tool command's shape)
 *   reader inner      reads the store file G2B_STORE and says what it got */
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static void run(const char *what, const char *path, char *const argv[]) {
	pid_t pid; int st = 0;
	int rc = posix_spawn(&pid, path, NULL, NULL, argv, environ);
	if (rc != 0) { printf("S %s: posix_spawn refused: %s\n", what, strerror(rc)); fflush(stdout); return; }
	waitpid(pid, &st, 0);
	printf("S %s: exit=%d\n", what, WIFEXITED(st) ? WEXITSTATUS(st) : -1); fflush(stdout);
}
int main(int argc, char **argv) {
	/* G2b P-A (PA-16 strict for Pi): G2B_SELF names the path this copy sits
	 * at when it stands for another harness's program (Pi's store reader);
	 * unset, Claude Code's, as before. */
	const char *self = getenv("G2B_SELF");
	if (!self || !*self) self = "/usr/local/lib/derm/bin/claude";
	if (argc > 1 && !strcmp(argv[1], "inner")) {
		char buf[64] = {0}; const char *r = buf;
		const char *store = getenv("G2B_STORE");
		int fd = store ? open(store, O_RDONLY) : -1;
		ssize_t n = fd < 0 ? -1 : read(fd, buf, sizeof buf - 1);
		if (n < 0) r = strerror(errno);
		printf("S inner argv0=%s store=%s\n", argv[0], r); fflush(stdout);
		return 0;
	}
	printf("S reader uid=%d\n", (int)getuid()); fflush(stdout);
	char *rg[] = {"rg", "inner", NULL};
	run("self-rg", self, rg);
	char *sh[] = {"sh", "-c", "exec \"$0\" inner", (char *)self, NULL};
	run("via-sh", "/bin/sh", sh);
	return 0;
}
