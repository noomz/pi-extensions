/* T24 P3.2 (Task 11 test 6): a program that puts itself in a sandbox: it execs sandbox-exec, which under the door
 * job's allow-all profile fails sandbox_apply and exits 71. Its real path passes the door job's static checks. */
#include <unistd.h>

int main(void) {
	char *argv[] = {"sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true", NULL};
	execv("/usr/bin/sandbox-exec", argv);
	return 1;
}
