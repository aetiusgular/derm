// Throwaway probe (G2b H2 settling run, P-E item 1). Never merged.
// The collector's one dev peer (PROTOCOL.md "Caller check": the plist's
// --dev-peer-path, exact path, development builds only). It speaks the
// collector's own socket protocol (PROTOCOL.md "Registration socket" and
// "Read socket"):
//   h2_peer register <pid> <chatId>   one register line on register.sock
//   h2_peer status                    {"v":1,"op":"status"} on read.sock
//   h2_peer events <sinceMs> <untilMs> one events request on read.sock
// It prints every reply line as it comes and exits at the socket's end.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static int talk(const char *path, const char *line, int one_reply) {
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) { perror("socket"); return 2; }
	struct sockaddr_un a; memset(&a, 0, sizeof a); a.sun_family = AF_UNIX;
	strncpy(a.sun_path, path, sizeof a.sun_path - 1);
	if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { perror(path); return 2; }
	size_t n = strlen(line), off = 0;
	while (off < n) { ssize_t w = write(fd, line + off, n - off); if (w <= 0) { perror("write"); return 2; } off += (size_t)w; }
	char buf[65536]; ssize_t r;
	while ((r = read(fd, buf, sizeof buf)) > 0) {
		fwrite(buf, 1, (size_t)r, stdout); fflush(stdout);
		if (one_reply && memchr(buf, '\n', (size_t)r)) break;
	}
	close(fd);
	return 0;
}

int main(int argc, char **argv) {
	const char *dir = "/var/run/derm-activity";
	char path[128], line[512];
	struct timeval tv; gettimeofday(&tv, NULL);
	long long now = (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
	if (argc == 4 && strcmp(argv[1], "register") == 0) {
		snprintf(path, sizeof path, "%s/register.sock", dir);
		snprintf(line, sizeof line, "{\"v\":1,\"op\":\"register\",\"pid\":%d,\"chatId\":\"%s\",\"kind\":\"harness\",\"at\":%lld}\n", atoi(argv[2]), argv[3], now);
		return talk(path, line, 1);
	}
	if (argc == 2 && strcmp(argv[1], "status") == 0) {
		snprintf(path, sizeof path, "%s/read.sock", dir);
		return talk(path, "{\"v\":1,\"op\":\"status\"}\n", 0);
	}
	if (argc == 4 && strcmp(argv[1], "events") == 0) {
		snprintf(path, sizeof path, "%s/read.sock", dir);
		snprintf(line, sizeof line, "{\"v\":1,\"op\":\"events\",\"since\":%lld,\"until\":%lld,\"limit\":10000}\n", atoll(argv[2]), atoll(argv[3]));
		return talk(path, line, 0);
	}
	fprintf(stderr, "usage: h2_peer register <pid> <chat> | status | events <since> <until>\n");
	return 64;
}
