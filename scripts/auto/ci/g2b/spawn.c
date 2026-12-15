/* G2b PA-16, CI only (from probe/g2b-chat-r2's g2b_spawn.c, PR-15):
 * posix_spawn argv[1] with argv0 argv[2] and the rest of the words. */
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
extern char **environ;
int main(int argc, char **argv) {
	if (argc < 3) return 2;
	pid_t pid; int st = 0;
	int rc = posix_spawn(&pid, argv[1], NULL, NULL, argv + 2, environ);
	if (rc != 0) { printf("posix_spawn refused: %s\n", strerror(rc)); return 126; }
	waitpid(pid, &st, 0);
	return WIFEXITED(st) ? WEXITSTATUS(st) : 125;
}
