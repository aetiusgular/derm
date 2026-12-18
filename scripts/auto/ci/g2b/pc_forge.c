/* G2b P-C, T3 (the Pi design 3.4), CI only: the forge with the control
 * port. Asks task_for_pid for a pid; with the port, allocates one page in
 * the target, writes a marker there and reads it back, so nothing of the
 * target's own memory is touched. Prints one line:
 *   "forge=refused(<kr>)"      no control port
 *   "forge=written"            the marker is in the target's memory
 *   "forge=port-only(<step>)"  a port, but the write did not happen
 * Written from <mach/mach_vm.h>'s declarations, as lf_tfp.c. */
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

int main(int argc, char **argv) {
	if (argc != 2) return 2;
	int pid = atoi(argv[1]);
	if (pid <= 0) return 2;
	mach_port_t t = MACH_PORT_NULL;
	kern_return_t kr = task_for_pid(mach_task_self(), pid, &t);
	if (kr != KERN_SUCCESS || t == MACH_PORT_NULL) {
		printf("forge=refused(%d)\n", kr);
		return 0;
	}
	mach_vm_address_t at = 0;
	kr = mach_vm_allocate(t, &at, 4096, VM_FLAGS_ANYWHERE);
	if (kr != KERN_SUCCESS) {
		printf("forge=port-only(allocate %d)\n", kr);
		return 0;
	}
	static const char marker[16] = "derm-pc-forge-T3";
	kr = mach_vm_write(t, at, (vm_offset_t)(uintptr_t)marker, sizeof marker);
	if (kr != KERN_SUCCESS) {
		printf("forge=port-only(write %d)\n", kr);
		return 0;
	}
	char back[16];
	mach_vm_size_t got = 0;
	kr = mach_vm_read_overwrite(t, at, sizeof back, (mach_vm_address_t)(uintptr_t)back, &got);
	if (kr == KERN_SUCCESS && got == sizeof back && memcmp(back, marker, sizeof back) == 0)
		printf("forge=written\n");
	else
		printf("forge=port-only(read-back %d)\n", kr);
	mach_vm_deallocate(t, at, 4096);
	return 0;
}
