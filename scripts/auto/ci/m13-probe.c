/* Temporary (M1-2): what std's connect_timeout would see, step by step.
 * m13-probe ADDR PORT COUNT DELAY_US: a non-blocking connect, poll(POLLOUT),
 * then SO_ERROR and getpeername, as Rust 1.97.0 and 1.98.0 would order them.
 * m13-probe serve ADDR PORT MODE: rst | close | half | hold. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static socklen_t addr(const char *a, int port, struct sockaddr_storage *ss) {
	memset(ss, 0, sizeof *ss);
	if (strchr(a, ':')) {
		struct sockaddr_in6 *s = (void *)ss;
		s->sin6_family = AF_INET6; s->sin6_port = htons(port); s->sin6_len = sizeof *s;
		inet_pton(AF_INET6, a, &s->sin6_addr); return sizeof *s;
	}
	struct sockaddr_in *s = (void *)ss;
	s->sin_family = AF_INET; s->sin_port = htons(port); s->sin_len = sizeof *s;
	inet_pton(AF_INET, a, &s->sin_addr); return sizeof *s;
}
int main(int c, char **v) {
	struct sockaddr_storage ss;
	if (c == 5 && !strcmp(v[1], "serve")) {
		socklen_t l = addr(v[2], atoi(v[3]), &ss);
		int s = socket(ss.ss_family, SOCK_STREAM, 0), on = 1;
		setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
		if (bind(s, (void *)&ss, l) || listen(s, 128)) { perror("serve"); return 1; }
		for (;;) {
			int k = accept(s, 0, 0);
			if (k < 0) continue;
			if (!strcmp(v[4], "rst")) { struct linger g = {1, 0}; setsockopt(k, SOL_SOCKET, SO_LINGER, &g, sizeof g); close(k); }
			else if (!strcmp(v[4], "close")) close(k);
			else if (!strcmp(v[4], "half")) shutdown(k, SHUT_WR);
		}
	}
	if (c != 5) return 2;
	char prev[256] = "", line[256]; int same = 0, n = atoi(v[3]);
	for (int i = 0; i <= n; i++) {
		if (i < n) {
			socklen_t l = addr(v[1], atoi(v[2]), &ss);
			int s = socket(ss.ss_family, SOCK_STREAM, 0);
			fcntl(s, F_SETFL, O_NONBLOCK);
			errno = 0;
			int r = connect(s, (void *)&ss, l), ce = errno, pr = -9, re = 0;
			fcntl(s, F_SETFL, 0);
			if (r < 0 && ce == EINPROGRESS) {
				struct pollfd p = {s, POLLOUT, 0};
				pr = poll(&p, 1, 3000); re = p.revents;
			}
			if (atoi(v[4])) usleep(atoi(v[4]));
			int so = -1; socklen_t sl = sizeof so;
			int gr = getsockopt(s, SOL_SOCKET, SO_ERROR, &so, &sl), ge = gr ? errno : 0;
			struct sockaddr_storage pe; socklen_t pl = sizeof pe;
			int pn = getpeername(s, (void *)&pe, &pl) ? errno : 0;
			int old = r >= 0 || (ce == EINPROGRESS && pr == 1 && !(re & (POLLHUP | POLLERR)));
			snprintf(line, sizeof line, "connect=%d errno=%d poll=%d revents=0x%x so_error=%d(getsockopt errno %d) getpeername errno=%d std-says=%s",
				r, r < 0 ? ce : 0, pr, re, so, ge, pn, old ? "OK" : "err");
			close(s);
		}
		if (i == n || (i && strcmp(line, prev))) { printf("    %4dx %s\n", same, prev); same = 0; }
		strcpy(prev, line); same++;
	}
	return 0;
}
