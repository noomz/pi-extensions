/*
 * T23 P2.4 (review F10a): a unix-socket dialer outside NET_PROGRAMS, so a call of it is boxed and meets the socket wall
 * (nc is a net program and routes legacy until T25). Built by bench/door-harness.ts.
 *   unix-dial <socket path> <line>   connects, writes <line> and a newline, exits 0; on failure prints why, exits 1.
 */
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: unix-dial <socket path> <line>\n");
		return 2;
	}
	struct sockaddr_un a;
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	if (strlen(argv[1]) >= sizeof a.sun_path) {
		fprintf(stderr, "unix-dial: path too long\n");
		return 2;
	}
	strcpy(a.sun_path, argv[1]);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
		perror("unix-dial: connect");
		return 1;
	}
	size_t n = strlen(argv[2]);
	if (write(fd, argv[2], n) != (ssize_t)n || write(fd, "\n", 1) != 1) {
		perror("unix-dial: write");
		return 1;
	}
	close(fd);
	return 0;
}
