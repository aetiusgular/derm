/* G2b L-F, M10 (i) (design 0.8, probe round 2's swaps), CI only:
 * renamex_np(argv[1], argv[2], RENAME_SWAP); prints why it failed. */
#include <errno.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
	if (argc != 3) return 2;
	if (renamex_np(argv[1], argv[2], RENAME_SWAP) != 0) {
		printf("%s\n", strerror(errno));
		return 1;
	}
	return 0;
}
