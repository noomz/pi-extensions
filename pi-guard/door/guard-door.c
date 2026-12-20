/*
 * guard-door: pi-guard's door (SPEC-boundary I.door, T23). One file, libSystem only. Two roles:
 *
 *   relay   guard-door --relay <socket> <markers> <control>
 *           Started by pi-guard on the host, one per session. Owns the session's door socket. For each connection it
 *           reads the caller's pid (LOCAL_PEERPID) and refuses, without passing anything on, a caller that is not
 *           sandboxed, that cannot write <markers>/<run>/probe, or that can write <control> (prototype 1: both tests are
 *           needed). Accepted requests go to pi-guard as one JSON line on stdout:
 *             {"id":N,"run":"<run>","pid":P,"cwd":"<b64>","argv":["<b64>",...]}
 *           pi-guard's frames come back on stdin as "<id> <o|e|l|s|x> <payload>" and are copied to that connection; a
 *           caller that hangs up is told as {"id":N,"gone":true}. Stdin EOF: the socket is removed and the relay exits.
 *
 *   client  guard-door <program> <args...>, or a link named after the program (first in the box PATH).
 *           Sends "<run> <b64 argv0> <b64 arg1> ...\n" to $PI_GUARD_DOOR with the run id of $PI_GUARD_RUN, then copies
 *           frames: "o <b64>" to fd 1, "e <b64>" to fd 2, "l <b64 path>" execs that path with the original argv inside
 *           the box, "x <code>" exits with it. Waits at most $PI_GUARD_DOOR_WAIT_MS between frames until "s" (started:
 *           the call was answered and the program runs), then for "x" or a hang-up with no wait of its own.
 *
 *   guard-door --version          prints the build hash.
 *   guard-door --check-run <id>   exits 0 when <id> has the shape of a run id.
 */
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef GUARD_DOOR_HASH
#define GUARD_DOOR_HASH "dev"
#endif

/* libsystem_sandbox (private API, as WebKit's SandboxSPI.h declares it). */
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
extern const int SANDBOX_CHECK_NO_REPORT;
#define SANDBOX_FILTER_NONE 0
#define SANDBOX_FILTER_PATH 1

#define MAX_REQ (1 << 20)
#define MAX_CONN 64

/* ---------- base64 ---------- */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *b64enc(const unsigned char *s, size_t n) {
	char *o = malloc(((n + 2) / 3) * 4 + 1), *p = o;
	if (!o) return NULL;
	for (size_t i = 0; i < n; i += 3) {
		unsigned v = s[i] << 16 | (i + 1 < n ? s[i + 1] << 8 : 0) | (i + 2 < n ? s[i + 2] : 0);
		*p++ = B64[v >> 18 & 63];
		*p++ = B64[v >> 12 & 63];
		*p++ = i + 1 < n ? B64[v >> 6 & 63] : '=';
		*p++ = i + 2 < n ? B64[v & 63] : '=';
	}
	*p = 0;
	return o;
}

static int b64val(int c) {
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

/* Decodes s[0..n) into a fresh buffer; -1 on a bad char. */
static long b64dec(const char *s, size_t n, unsigned char **out) {
	unsigned char *o = malloc(n / 4 * 3 + 3);
	long k = 0;
	unsigned v = 0;
	int bits = 0;
	if (!o) return -1;
	for (size_t i = 0; i < n; i++) {
		if (s[i] == '=') break;
		int d = b64val((unsigned char)s[i]);
		if (d < 0) {
			free(o);
			return -1;
		}
		v = v << 6 | (unsigned)d;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			o[k++] = (unsigned char)(v >> bits & 0xff);
		}
	}
	*out = o;
	return k;
}

static int is_b64_word(const char *s, size_t n) {
	for (size_t i = 0; i < n; i++)
		if (b64val((unsigned char)s[i]) < 0 && s[i] != '=') return 0;
	return 1;
}

/* ---------- shared ---------- */
static int write_all(int fd, const char *s, size_t n) {
	while (n) {
		ssize_t w = write(fd, s, n);
		if (w < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		s += w;
		n -= (size_t)w;
	}
	return 0;
}

/* The run id the box carries: one path component, never "." or "..": ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$. */
static int run_ok(const char *s, size_t n) {
	if (n < 1 || n > 80) return 0;
	for (size_t i = 0; i < n; i++) {
		char c = s[i];
		int word = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
		if (!word && (i == 0 || (c != '.' && c != '-'))) return 0;
	}
	return 1;
}

/* ---------- relay ---------- */
struct conn {
	int fd;
	unsigned long id;
	char *buf;
	size_t len;
	int asked; /* the request went to pi-guard */
};

static struct conn conns[MAX_CONN];
static const char *sock_path;

static void relay_out(const char *s) {
	if (write_all(1, s, strlen(s)) < 0) _exit(0);
}

static void conn_close(struct conn *c, int tell) {
	if (c->fd < 0) return;
	if (tell && c->asked) {
		char line[64];
		snprintf(line, sizeof line, "{\"id\":%lu,\"gone\":true}\n", c->id);
		relay_out(line);
	}
	close(c->fd);
	free(c->buf);
	c->fd = -1;
	c->buf = NULL;
	c->len = 0;
	c->asked = 0;
}

static void refuse(struct conn *c, const char *why) {
	char *m = b64enc((const unsigned char *)why, strlen(why));
	if (m) {
		write_all(c->fd, "e ", 2);
		write_all(c->fd, m, strlen(m));
		write_all(c->fd, "\n", 1);
		free(m);
	}
	write_all(c->fd, "x 126\n", 6);
	conn_close(c, 0);
}

/* Prototype 1's predicate: sandboxed, may write its run's marker, may not write the control path. */
static int member(pid_t pid, const char *markers, const char *control, const char *run, size_t runlen) {
	char probe[PATH_MAX];
	if (snprintf(probe, sizeof probe, "%s/%.*s/probe", markers, (int)runlen, run) >= (int)sizeof probe) return 0;
	if (sandbox_check(pid, NULL, SANDBOX_FILTER_NONE) != 1) return 0;
	if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, probe) != 0) return 0;
	if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, control) == 0) return 0;
	return 1;
}

static void handle_request(struct conn *c, const char *markers, const char *control) {
	pid_t pid = 0;
	socklen_t pl = sizeof pid;
	char *line = c->buf, *sp;
	size_t n = c->len;
	if (getsockopt(c->fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &pl) != 0 || pid <= 0) return refuse(c, "pi-guard: the door could not tell who called\n");
	sp = memchr(line, ' ', n);
	size_t runlen = sp ? (size_t)(sp - line) : n;
	if (!run_ok(line, runlen)) return refuse(c, "pi-guard: the door is only for calls pi-guard runs in its sandbox\n");
	if (!member(pid, markers, control, line, runlen)) return refuse(c, "pi-guard: the door is only for calls pi-guard runs in its sandbox\n");
	/* Every argv word must be base64, so the JSON line below holds no text the caller chose. */
	size_t argc = 0;
	for (size_t i = runlen; i < n;) {
		if (line[i] != ' ') return refuse(c, "pi-guard: bad door request\n");
		size_t j = i + 1;
		while (j < n && line[j] != ' ') j++;
		if (!is_b64_word(line + i + 1, j - i - 1)) return refuse(c, "pi-guard: bad door request\n");
		argc++;
		i = j;
	}
	if (!argc) return refuse(c, "pi-guard: bad door request\n");
	struct proc_vnodepathinfo vpi;
	const char *cwd = "";
	if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof vpi) == (int)sizeof vpi) cwd = vpi.pvi_cdir.vip_path;
	char *cwd64 = b64enc((const unsigned char *)cwd, strlen(cwd));
	size_t cap = n * 2 + strlen(cwd64 ? cwd64 : "") + 256;
	char *out = malloc(cap);
	if (!out || !cwd64) {
		free(out);
		free(cwd64);
		return refuse(c, "pi-guard: out of memory\n");
	}
	size_t k = (size_t)snprintf(out, cap, "{\"id\":%lu,\"run\":\"%.*s\",\"pid\":%d,\"cwd\":\"%s\",\"argv\":[", c->id, (int)runlen, line, (int)pid, cwd64);
	int first = 1;
	for (size_t i = runlen; i < n;) {
		size_t j = i + 1;
		while (j < n && line[j] != ' ') j++;
		k += (size_t)snprintf(out + k, cap - k, "%s\"%.*s\"", first ? "" : ",", (int)(j - i - 1), line + i + 1);
		first = 0;
		i = j;
	}
	snprintf(out + k, cap - k, "]}\n");
	c->asked = 1;
	relay_out(out);
	free(out);
	free(cwd64);
}

static void conn_read(struct conn *c, const char *markers, const char *control) {
	if (c->asked) {
		/* After the request a caller sends nothing; EOF or an error means it hung up. */
		char tmp[256];
		ssize_t r = read(c->fd, tmp, sizeof tmp);
		if (r <= 0) conn_close(c, 1);
		return;
	}
	if (!c->buf) c->buf = malloc(MAX_REQ + 1);
	if (!c->buf) return conn_close(c, 0);
	ssize_t r = read(c->fd, c->buf + c->len, MAX_REQ - c->len);
	if (r <= 0) return conn_close(c, 0);
	c->len += (size_t)r;
	char *nl = memchr(c->buf, '\n', c->len);
	if (nl) {
		c->len = (size_t)(nl - c->buf);
		return handle_request(c, markers, control);
	}
	if (c->len >= MAX_REQ) refuse(c, "pi-guard: door request too long\n");
}

/* One frame line from pi-guard: "<id> <type> <payload>". */
static void frame(char *line) {
	char *sp = strchr(line, ' ');
	if (!sp) return;
	*sp = 0;
	unsigned long id = strtoul(line, NULL, 10);
	for (int i = 0; i < MAX_CONN; i++) {
		struct conn *c = &conns[i];
		if (c->fd < 0 || !c->asked || c->id != id) continue;
		size_t n = strlen(sp + 1);
		sp[1 + n] = '\n';
		if (write_all(c->fd, sp + 1, n + 1) < 0) conn_close(c, 1);
		else if (sp[1] == 'x' || sp[1] == 'l') conn_close(c, 0);
		sp[1 + n] = 0;
		return;
	}
}

static void relay_exit(int code) {
	if (sock_path) unlink(sock_path);
	_exit(code);
}

static void on_signal(int sig) {
	(void)sig;
	relay_exit(0);
}

static int relay(const char *path, const char *markers, const char *control) {
	struct sockaddr_un a = {0};
	if (strlen(path) >= sizeof a.sun_path) {
		fprintf(stderr, "guard-door: socket path too long\n");
		return 2;
	}
	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);
	signal(SIGHUP, on_signal);
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, path);
	int ls = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ls < 0) return 2;
	unlink(path);
	umask(077);
	if (bind(ls, (struct sockaddr *)&a, sizeof a) != 0 || listen(ls, 16) != 0) {
		fprintf(stderr, "guard-door: cannot listen at %s: %s\n", path, strerror(errno));
		return 2;
	}
	sock_path = path;
	for (int i = 0; i < MAX_CONN; i++) conns[i].fd = -1;
	relay_out("{\"ready\":true}\n");
	unsigned long next = 1;
	char *in = malloc(MAX_REQ * 4 + 1);
	size_t inlen = 0;
	if (!in) relay_exit(2);
	for (;;) {
		struct pollfd p[MAX_CONN + 2];
		int idx[MAX_CONN + 2];
		int np = 0;
		p[np].fd = 0, p[np].events = POLLIN, idx[np++] = -2;
		p[np].fd = ls, p[np].events = POLLIN, idx[np++] = -1;
		for (int i = 0; i < MAX_CONN; i++)
			if (conns[i].fd >= 0) p[np].fd = conns[i].fd, p[np].events = POLLIN, idx[np++] = i;
		if (poll(p, (nfds_t)np, -1) < 0) {
			if (errno == EINTR) continue;
			relay_exit(2);
		}
		for (int k = 0; k < np; k++) {
			if (!p[k].revents) continue;
			if (idx[k] == -2) {
				ssize_t r = read(0, in + inlen, MAX_REQ * 4 - inlen);
				if (r <= 0) relay_exit(0);
				inlen += (size_t)r;
				char *s = in, *nl;
				while ((nl = memchr(s, '\n', inlen - (size_t)(s - in)))) {
					*nl = 0;
					frame(s);
					s = nl + 1;
				}
				inlen -= (size_t)(s - in);
				memmove(in, s, inlen);
				if (inlen >= MAX_REQ * 4) inlen = 0;
			} else if (idx[k] == -1) {
				int fd = accept(ls, NULL, NULL);
				if (fd < 0) continue;
				int slot = -1;
				for (int i = 0; i < MAX_CONN; i++)
					if (conns[i].fd < 0) {
						slot = i;
						break;
					}
				struct timeval tv = {5, 0};
				setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
				if (slot < 0) {
					struct conn tmp = {fd, 0, NULL, 0, 0};
					refuse(&tmp, "pi-guard: the door is busy; try again\n");
					continue;
				}
				conns[slot] = (struct conn){fd, next++, NULL, 0, 0};
			} else {
				conn_read(&conns[idx[k]], markers, control);
			}
		}
	}
}

/* ---------- client ---------- */
static int client(const char *prog, int argc, char **argv) {
	const char *sock = getenv("PI_GUARD_DOOR"), *run = getenv("PI_GUARD_RUN"), *wait = getenv("PI_GUARD_DOOR_WAIT_MS");
	if (!sock || !run || !*sock || !*run) {
		fprintf(stderr, "pi-guard: %s runs on this machine only through pi-guard's door, inside a pi-guard sandbox\n", prog);
		return 126;
	}
	long waitms = wait ? strtol(wait, NULL, 10) : 0;
	if (waitms <= 0) waitms = 130000;
	struct sockaddr_un a = {0};
	if (strlen(sock) >= sizeof a.sun_path) return 126;
	a.sun_family = AF_UNIX;
	strcpy(a.sun_path, sock);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
		fprintf(stderr, "pi-guard: %s: the door is closed (%s)\n", prog, strerror(errno));
		return 126;
	}
	signal(SIGPIPE, SIG_IGN);
	size_t cap = strlen(run) + 2, len;
	for (int i = 0; i < argc; i++) cap += (strlen(i ? argv[i] : prog) + 2) / 3 * 4 + 2;
	char *req = malloc(cap + 4);
	if (!req) return 126;
	len = (size_t)snprintf(req, cap, "%s", run);
	for (int i = 0; i < argc; i++) {
		const char *s = i ? argv[i] : prog;
		char *e = b64enc((const unsigned char *)s, strlen(s));
		if (!e) return 126;
		len += (size_t)snprintf(req + len, cap + 4 - len, " %s", e);
		free(e);
	}
	req[len++] = '\n';
	if (write_all(fd, req, len) < 0) {
		fprintf(stderr, "pi-guard: %s: the door hung up\n", prog);
		return 126;
	}
	free(req);
	size_t bcap = 1 << 16, blen = 0;
	int started = 0;
	char *buf = malloc(bcap);
	if (!buf) return 126;
	for (;;) {
		char *nl;
		while ((nl = memchr(buf, '\n', blen))) {
			*nl = 0;
			size_t ln = (size_t)(nl - buf);
			if (ln >= 2 && (buf[0] == 'o' || buf[0] == 'e' || buf[0] == 'l') && buf[1] == ' ') {
				unsigned char *d = NULL;
				long dn = b64dec(buf + 2, ln - 2, &d);
				if (dn >= 0 && buf[0] == 'l') {
					char *pathz = malloc((size_t)dn + 1);
					memcpy(pathz, d, (size_t)dn);
					pathz[dn] = 0;
					argv[0] = (char *)prog;
					execv(pathz, argv);
					fprintf(stderr, "pi-guard: %s: %s\n", pathz, strerror(errno));
					return 126;
				}
				if (dn > 0) write_all(buf[0] == 'o' ? 1 : 2, (const char *)d, (size_t)dn);
				free(d);
			} else if (ln >= 2 && buf[0] == 'x' && buf[1] == ' ') {
				return (int)strtol(buf + 2, NULL, 10);
			} else if (ln >= 1 && buf[0] == 's' && (ln == 1 || buf[1] == ' ')) {
				started = 1;
			}
			blen -= ln + 1;
			memmove(buf, nl + 1, blen);
		}
		if (blen == bcap) {
			bcap *= 2;
			buf = realloc(buf, bcap);
			if (!buf) return 126;
		}
		struct pollfd p = {fd, POLLIN, 0};
		int pr = poll(&p, 1, started ? -1 : (int)(waitms > INT_MAX ? INT_MAX : waitms));
		if (pr < 0 && errno == EINTR) continue;
		if (pr == 0) {
			fprintf(stderr, "pi-guard: waiting for the person (no answer yet); run it again to ask again\n");
			return 75;
		}
		ssize_t r = read(fd, buf + blen, bcap - blen);
		if (r <= 0) {
			fprintf(stderr, "pi-guard: %s: the door hung up\n", prog);
			return 126;
		}
		blen += (size_t)r;
	}
}

int main(int argc, char **argv) {
	const char *base = strrchr(argv[0], '/');
	base = base ? base + 1 : argv[0];
	if (strcmp(base, "guard-door") != 0) return client(base, argc, argv);
	if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
		printf("guard-door %s\n", GUARD_DOOR_HASH);
		return 0;
	}
	if (argc == 3 && strcmp(argv[1], "--check-run") == 0) return run_ok(argv[2], strlen(argv[2])) ? 0 : 1;
	if (argc == 5 && strcmp(argv[1], "--relay") == 0) return relay(argv[2], argv[3], argv[4]);
	if (argc < 2 || argv[1][0] == '-') {
		fprintf(stderr, "usage: guard-door <program> [args...]\n");
		return 2;
	}
	const char *p = strrchr(argv[1], '/');
	return client(p ? p + 1 : argv[1], argc - 1, argv + 1);
}
