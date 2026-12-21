/* T24 P3.2 (Task 10, 11): a host program for door-job tests. Double-forks, calls setsid, and sleeps argv[1] seconds
 * (default 60) in the grandchild; the leader exits 0 at once. With argv[2], the grandchild first appends its pid to that file. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
	int secs = argc > 1 ? atoi(argv[1]) : 60;
	pid_t p = fork();
	if (p < 0) return 1;
	if (p > 0) return 0;
	setsid();
	p = fork();
	if (p < 0) _exit(1);
	if (p > 0) _exit(0);
	if (argc > 2) {
		FILE *f = fopen(argv[2], "a");
		if (f) {
			fprintf(f, "%d\n", (int)getpid());
			fclose(f);
		}
	}
	for (int i = 0; i < secs * 10; i++) usleep(100000);
	return 0;
}
