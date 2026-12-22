/* G2b L-F, M13 (design g2b_settings_port_design.md 2.8 and section 4),
 * CI only: an unentitled caller asks for each task-port flavour of a pid
 * (control, read, inspect, name), then tries to map and read one region
 * of it with the first port it got that is not the name port. Prints one
 * line: "control=<granted|refused(kr)> read=... inspect=... name=...
 * region=<read|mapped|none>". Written from the Mach traps' declarations
 * (<mach/mach_traps.h>); probe round 2's tfp is not in this repository.
 *
 * task_read_for_pid and task_inspect_for_pid are BSD system calls 539 and
 * 538 (xnu bsd/kern/syscalls.master, apple-oss-distributions/xnu main,
 * f6217f89), whose stubs libsystem_kernel exports (the SDK's
 * usr/lib/system/libsystem_kernel.tbd lists _task_read_for_pid and
 * _task_inspect_for_pid; read in MacOSX11.3.sdk). Their only declaration is
 * in xnu's bsd/sys/proc.h under #ifdef PRIVATE, which the public SDK leaves
 * out, so Xcode 27.1's clang refused them as undeclared (CI run
 * 50204982757). They are declared here as xnu declares them. */
#include <mach/mach.h>
#include <mach/mach_traps.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

/* xnu bsd/sys/proc.h, PRIVATE (macOS 11.3 and later). */
extern int task_inspect_for_pid(unsigned int target_tport, int pid, unsigned int *t);
extern int task_read_for_pid(unsigned int target_tport, int pid, unsigned int *t);

static mach_port_t usable = MACH_PORT_NULL;

static void ask(const char *what, kern_return_t kr, mach_port_t port, int reads) {
	if (kr == KERN_SUCCESS && port != MACH_PORT_NULL) {
		printf("%s=granted ", what);
		if (reads && usable == MACH_PORT_NULL) usable = port;
	} else {
		printf("%s=refused(%d) ", what, kr);
	}
}

int main(int argc, char **argv) {
	if (argc != 2) return 2;
	int pid = atoi(argv[1]);
	if (pid <= 0) return 2;
	mach_port_t t = MACH_PORT_NULL;
	kern_return_t kr = task_for_pid(mach_task_self(), pid, &t);
	ask("control", kr, t, 1);
	t = MACH_PORT_NULL;
	kr = task_read_for_pid(mach_task_self(), pid, &t);
	ask("read", kr, t, 1);
	t = MACH_PORT_NULL;
	kr = task_inspect_for_pid(mach_task_self(), pid, &t);
	ask("inspect", kr, t, 0);
	t = MACH_PORT_NULL;
	kr = task_name_for_pid(mach_task_self(), pid, &t);
	ask("name", kr, t, 0);
	const char *region = "none";
	if (usable != MACH_PORT_NULL) {
		mach_vm_address_t addr = 0;
		mach_vm_size_t size = 0;
		vm_region_basic_info_data_64_t info;
		mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
		mach_port_t object = MACH_PORT_NULL;
		kr = mach_vm_region(usable, &addr, &size, VM_REGION_BASIC_INFO_64,
			(vm_region_info_t)&info, &count, &object);
		if (kr == KERN_SUCCESS) {
			unsigned char buf[16];
			mach_vm_size_t got = 0;
			region = "mapped";
			if (mach_vm_read_overwrite(usable, addr, sizeof buf,
				(mach_vm_address_t)(uintptr_t)buf, &got) == KERN_SUCCESS && got > 0)
				region = "read";
		}
	}
	printf("region=%s\n", region);
	return 0;
}
