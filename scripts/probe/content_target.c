/* Throwaway probe (docs/macos_taskport.md section 6; content-route test).
 * Never merged. Puts a canary (argv[1]) into malloc memory two ways:
 *  - REFERENCED: copied into several heap blocks kept alive in a global array
 *    (this mirrors Claude Code's OAuth token, which is referenced, live heap);
 *  - LEAKED: one heap block whose only pointer is dropped (so `leaks` reports
 *    it), present only when argv[2] == "withleak".
 * Then it sleeps. Which blocks a tool's hit implies tells referenced-memory
 * extraction (the real question) apart from leak reporting. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NREF 6

int main(int argc, char **argv) {
	static char *kept[NREF];
	const char *c = argc > 1 ? argv[1] : "canary";
	size_t n = strlen(c);
	for (int i = 0; i < NREF; i++) {
		kept[i] = malloc(4096);
		if (kept[i]) {
			memset(kept[i], 0, 4096);
			memcpy(kept[i], c, n < 4095 ? n : 4095);
		}
	}
	if (argc > 2 && strcmp(argv[2], "withleak") == 0) {
		char *leak = malloc(4096);
		if (leak) {
			memset(leak, 0, 4096);
			memcpy(leak, c, n < 4095 ? n : 4095);
		}
		leak = NULL; /* drop the only pointer: a leak for `leaks` to find */
		(void)leak;
	}
	/* keep `kept` reachable so it is never a leak */
	for (int i = 0; i < NREF; i++)
		if (kept[i]) kept[i][0] = c[0];
	sleep(argc > 3 ? atoi(argv[3]) : 600);
	return 0;
}
