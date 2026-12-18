/* G2b L-F, M13, CI only: a target that waits to be asked about. Built
 * ad hoc (the linker's signature); a copy is re-signed ad hoc with
 * com.apple.security.get-task-allow (design section 4, M13's targets). */
#include <unistd.h>
int main(void) {
	for (;;) pause();
}
