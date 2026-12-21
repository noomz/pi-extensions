/*
 * guard-door: pi-guard's door (SPEC-boundary I.door, T23). One file, libSystem only. Two roles:
 *
 *   relay   guard-door --relay <socket> <markers> <control>
 *           Started by pi-guard on the host, one per session. Owns the session's door socket. For each connection it
 *           reads the caller's pid (LOCAL_PEERPID) and refuses, without passing anything on, a caller that is not
 *           sandboxed, that cannot write <markers>/<run>/probe, or that can write <control> (prototype 1: both tests are
 *           needed). Accepted requests go to pi-guard as one JSON line on stdout:
 *             {"id":N,"run":"<run>","pid":P,"cwd":"<b64>","argv":["<b64>",...]}
 *           T24 P3.2 (D10): a request line that starts "!job " is a door-job request; the relay strips it and adds
 *           "job":true (an older relay refuses it: "!" is no run id).
 *           pi-guard's frames come back on stdin as "<id> <o|e|l|s|x> <payload>" and are copied to that connection; a
 *           caller that hangs up is told as {"id":N,"gone":true}. Stdin EOF: the socket is removed and the relay exits.
 *           Sockets are non-blocking: each caller's frames wait in its own queue, and a caller whose queue passes QCAP
 *           (it stopped reading) is closed and told as gone. A connection without its request line after IDLE_MS is
 *           closed; a peer pid holds at most MAX_UNASKED such connections.
 *
 *   client  guard-door <program> <args...>, or a link named after the program (first in the box PATH).
 *           Sends "<run> <b64 argv0> <b64 arg1> ...\n" to $PI_GUARD_DOOR with the run id of $PI_GUARD_RUN, then copies
 *           frames: "o <b64>" to fd 1, "e <b64>" to fd 2, "l <b64 path>" execs that path with the original argv inside
 *           the box, "x <code>" exits with it. Waits at most $PI_GUARD_DOOR_WAIT_MS between frames until "s" (started:
 *           the call was answered and the program runs), then for "x" or a hang-up with no wait of its own.
 *
 *   guard-door --job <program> <args...>  (client) asks to start <program> as a door job: "!job <run> <b64 argv>...", the
 *           program as given (a path is kept, not cut to its name). Only this spelling sets job; a link never does.
 *   guard-door --version          prints the build hash.
 *   guard-door --probe            prints the caller check in use: token (sandbox_check_by_audit_token) or pid.
 *   guard-door --check-run <id>   exits 0 when <id> has the shape of a run id.
 */
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach/message.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef GUARD_DOOR_HASH
#define GUARD_DOOR_HASH "dev"
#endif

/* libsystem_sandbox (private API, as WebKit's SandboxSPI.h declares it). */
extern int sandbox_check(pid_t pid, const char *operation, int type, ...);
extern const int SANDBOX_CHECK_NO_REPORT;
#define SANDBOX_FILTER_NONE 0
#define SANDBOX_FILTER_PATH 1
/* Review F8d, Open question 24: sandbox_check_by_audit_token (private API too), looked up at start. With it the caller
 * check names the process the kernel vouched for at connect time; without it, the pid plus its start time. */
typedef int (*check_token_fn)(audit_token_t, const char *, int, ...);
static check_token_fn check_token;

static void probe_peer_check(int force_pid) {
	check_token = force_pid ? NULL : (check_token_fn)dlsym(RTLD_DEFAULT, "sandbox_check_by_audit_token");
}

/* The pid's start time in microseconds: which process the number names. 0: no such process. */
static unsigned long long start_of(pid_t pid) {
	struct proc_bsdinfo bi;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi) return 0;
	return (unsigned long long)bi.pbi_start_tvsec * 1000000ull + bi.pbi_start_tvusec;
}

/* T24 D2: a control or marker path the scan may trust: a regular file, not a link, owned by us. */
static int place_ok(const char *p) {
	struct stat st;
	return lstat(p, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == getuid();
}

/* Prototype 1's predicate (T24 D2, review G1 F3.1): sandboxed, may write marker, may not write control. Any error (-1) is
 * a no: an error on the control is never read as denied. */
static int flagged(pid_t pid, const char *marker, const char *control) {
	if (sandbox_check(pid, NULL, SANDBOX_FILTER_NONE) != 1) return 0;
	if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, control) != 1) return 0;
	return sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, marker) == 0;
}

#define MAX_REQ (1 << 20)
#define MAX_CONN 64
/* Review F8b: a connection must send its request line within IDLE_MS; a peer pid holds at most MAX_UNASKED connections
 * that have not; a caller's queued answer above QCAP means it stopped reading. QCAP holds the base64 frames of the
 * largest output pi-guard passes on (16 MiB, src/door/server.ts runHelper). */
#define IDLE_MS 2000
#define MAX_UNASKED 8
#define QCAP ((size_t)32 << 20)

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
/* Review 2, finding 1: appends to out[*k..cap). 0 when it did not fit: nothing is written past cap, and *k never passes it. */
static int putf(char *out, size_t cap, size_t *k, const char *fmt, ...) {
	if (*k >= cap) return 0;
	va_list ap;
	va_start(ap, fmt);
	int w = vsnprintf(out + *k, cap - *k, fmt, ap);
	va_end(ap);
	if (w < 0 || (size_t)w >= cap - *k) return 0;
	*k += (size_t)w;
	return 1;
}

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
	pid_t pid; /* the peer at accept time */
	unsigned long long start; /* its start time at accept time (0: gone) */
	audit_token_t token; /* its audit token at accept time (has_token) */
	int has_token;
	long long deadline; /* ms: the request line must arrive by then */
	char *out; /* frames queued for the caller: out[ooff..olen) */
	size_t olen, ooff, ocap;
	int closing; /* close once the queue drains (after "x" or "l", or a refusal) */
};

static struct conn conns[MAX_CONN];
static const char *sock_path;

static void relay_out(const char *s) {
	if (write_all(1, s, strlen(s)) < 0) _exit(0);
}

static long long now_ms(void) {
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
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
	free(c->out);
	*c = (struct conn){.fd = -1};
}

/* Writes what the socket takes now (it is non-blocking); the rest waits for POLLOUT. A broken socket: closed, told. */
static void conn_flush(struct conn *c) {
	while (c->ooff < c->olen) {
		ssize_t w = write(c->fd, c->out + c->ooff, c->olen - c->ooff);
		if (w < 0) {
			if (errno == EINTR) continue;
			if (errno == EAGAIN || errno == EWOULDBLOCK) return;
			return conn_close(c, 1);
		}
		c->ooff += (size_t)w;
	}
	c->ooff = c->olen = 0;
	if (c->closing) conn_close(c, 0);
}

/* Queues n bytes for the caller. Past QCAP the caller has stopped reading: closed, pi-guard told. -1: closed. */
static int conn_queue(struct conn *c, const char *s, size_t n) {
	size_t pending = c->olen - c->ooff;
	if (pending + n > QCAP) {
		conn_close(c, 1);
		return -1;
	}
	if (c->ooff && c->ooff >= pending) {
		memmove(c->out, c->out + c->ooff, pending);
		c->olen = pending;
		c->ooff = 0;
	}
	if (c->olen + n > c->ocap) {
		size_t cap = c->ocap ? c->ocap : 1 << 16;
		while (cap < c->olen + n) cap *= 2;
		char *o = realloc(c->out, cap);
		if (!o) {
			conn_close(c, 1);
			return -1;
		}
		c->out = o;
		c->ocap = cap;
	}
	memcpy(c->out + c->olen, s, n);
	c->olen += n;
	return 0;
}

static void refuse(struct conn *c, const char *why) {
	char *m = b64enc((const unsigned char *)why, strlen(why));
	if (m) {
		size_t n = strlen(m);
		char *line = malloc(n + 10);
		if (line) {
			snprintf(line, n + 10, "e %s\nx 126\n", m);
			conn_queue(c, line, strlen(line));
			free(line);
		}
		free(m);
	}
	if (c->fd < 0) return;
	c->closing = 1;
	conn_flush(c);
}

/* Prototype 1's predicate: sandboxed, may write its run's marker, may not write the control path. */
static int member(const struct conn *c, const char *markers, const char *control, const char *run, size_t runlen) {
	char probe[PATH_MAX];
	if (snprintf(probe, sizeof probe, "%s/%.*s/probe", markers, (int)runlen, run) >= (int)sizeof probe) return 0;
	/* T24 review G1 F3.1: the control and the marker must be there (regular files of ours), or no answer means anything. */
	if (!place_ok(control) || !place_ok(probe)) return 0;
	/* Review 2, finding 11a: with the token check in use, a caller whose token could not be read is refused, never checked
	 * by its pid instead. */
	if (check_token && !c->has_token) return 0;
	if (check_token) {
		if (check_token(c->token, NULL, SANDBOX_FILTER_NONE) != 1) return 0;
		if (check_token(c->token, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, probe) != 0) return 0;
		if (check_token(c->token, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, control) != 1) return 0;
		return 1;
	}
	pid_t pid = c->pid;
	if (sandbox_check(pid, NULL, SANDBOX_FILTER_NONE) != 1) return 0;
	if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, probe) != 0) return 0;
	if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, control) != 1) return 0;
	return 1;
}

static void handle_request(struct conn *c, const char *markers, const char *control) {
	pid_t pid = c->pid;
	char *line = c->buf, *sp;
	size_t n = c->len;
	/* T24 P3.2 (D10, review G1 F6.5): a door-job request; the flag is the relay's own boolean, never caller text. */
	int job = 0;
	if (n >= 5 && memcmp(line, "!job ", 5) == 0) {
		job = 1;
		line += 5;
		n -= 5;
	}
	/* Review F8d: the pid read at accept still names the process that connected (not a reused number). */
	if (pid <= 0 || !c->start || start_of(pid) != c->start) return refuse(c, "pi-guard: the door could not tell who called\n");
	sp = memchr(line, ' ', n);
	size_t runlen = sp ? (size_t)(sp - line) : n;
	if (!run_ok(line, runlen)) return refuse(c, "pi-guard: the door is only for calls pi-guard runs in its sandbox\n");
	if (!member(c, markers, control, line, runlen)) return refuse(c, "pi-guard: the door is only for calls pi-guard runs in its sandbox\n");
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
	/* Review 2, finding 11b: a cwd that cannot be read is refused, never sent as "" (pi-guard reads bare words under it). */
	if (proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &vpi, sizeof vpi) != (int)sizeof vpi || vpi.pvi_cdir.vip_path[0] != '/') return refuse(c, "pi-guard: the door could not read the caller's folder\n");
	vpi.pvi_cdir.vip_path[sizeof vpi.pvi_cdir.vip_path - 1] = 0;
	const char *cwd = vpi.pvi_cdir.vip_path;
	/* The cwd was read by pid: the same process still holds it. */
	if (start_of(pid) != c->start) return refuse(c, "pi-guard: the door could not tell who called\n");
	char *cwd64 = b64enc((const unsigned char *)cwd, strlen(cwd));
	if (!cwd64) return refuse(c, "pi-guard: out of memory\n");
	/*
	 * Review 2, finding 1: sized from what is written, not from n. The n - runlen bytes after the run id are argc words, each
	 * with its leading space; a word goes out as ,"<word>": its bytes plus 3, so the words take (n - runlen) + 2 * argc. An
	 * empty word is 1 byte in and 3 out. 128 holds the fixed text, the id (20 digits), the pid (11) and "]}\n\0". n is at
	 * most MAX_REQ and the cwd at most PATH_MAX, so the sum cannot overflow. Every write is checked anyway (putf).
	 */
	size_t cap = 128 + 16 + runlen + strlen(cwd64) + (n - runlen) + 2 * argc;
	char *out = malloc(cap);
	if (!out) {
		free(cwd64);
		return refuse(c, "pi-guard: out of memory\n");
	}
	size_t k = 0;
	int ok = putf(out, cap, &k, "{\"id\":%lu,\"run\":\"%.*s\",\"pid\":%d,\"cwd\":\"%s\",%s\"argv\":[", c->id, (int)runlen, line, (int)pid, cwd64, job ? "\"job\":true," : "");
	int first = 1;
	for (size_t i = runlen; ok && i < n;) {
		size_t j = i + 1;
		while (j < n && line[j] != ' ') j++;
		ok = putf(out, cap, &k, "%s\"%.*s\"", first ? "" : ",", (int)(j - i - 1), line + i + 1);
		first = 0;
		i = j;
	}
	ok = ok && putf(out, cap, &k, "]}\n");
	free(cwd64);
	if (!ok) {
		free(out);
		return refuse(c, "pi-guard: door request too long\n");
	}
	c->asked = 1;
	relay_out(out);
	free(out);
}

/* A read that got nothing now (non-blocking) is not a hang-up. */
static int read_gone(ssize_t r) {
	return r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR);
}

static void conn_read(struct conn *c, const char *markers, const char *control) {
	if (c->asked || c->closing) {
		/* After the request a caller sends nothing; EOF or an error means it hung up. */
		char tmp[256];
		ssize_t r = read(c->fd, tmp, sizeof tmp);
		if (read_gone(r)) conn_close(c, 1);
		return;
	}
	if (!c->buf) c->buf = malloc(MAX_REQ + 1);
	if (!c->buf) return conn_close(c, 0);
	ssize_t r = read(c->fd, c->buf + c->len, MAX_REQ - c->len);
	if (r < 0 && !read_gone(r)) return;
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
		if (c->fd < 0 || !c->asked || c->closing || c->id != id) continue;
		size_t n = strlen(sp + 1);
		sp[1 + n] = '\n';
		int ok = conn_queue(c, sp + 1, n + 1) == 0;
		sp[1 + n] = 0;
		if (!ok) return;
		if (sp[1] == 'x' || sp[1] == 'l') c->closing = 1;
		/* Review F8b: never blocks; a caller that stops reading only grows its own queue. */
		conn_flush(c);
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

static int relay(const char *path, const char *markers, const char *control, int force_pid) {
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
	probe_peer_check(force_pid);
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
		/* Review F8b: a connection that has not sent its request line by its deadline is closed, with no line out. */
		long long now = now_ms();
		int wait = -1;
		for (int i = 0; i < MAX_CONN; i++) {
			struct conn *c = &conns[i];
			if (c->fd < 0 || c->asked) continue;
			if (now >= c->deadline) {
				conn_close(c, 0);
				continue;
			}
			int left = (int)(c->deadline - now);
			if (wait < 0 || left < wait) wait = left;
		}
		p[np].fd = 0, p[np].events = POLLIN, idx[np++] = -2;
		p[np].fd = ls, p[np].events = POLLIN, idx[np++] = -1;
		for (int i = 0; i < MAX_CONN; i++)
			if (conns[i].fd >= 0) p[np].fd = conns[i].fd, p[np].events = (short)(POLLIN | (conns[i].olen > conns[i].ooff ? POLLOUT : 0)), idx[np++] = i;
		if (poll(p, (nfds_t)np, wait) < 0) {
			if (errno == EINTR) continue;
			relay_exit(2);
		}
		for (int k = 0; k < np; k++) {
			if (!p[k].revents) continue;
			if (idx[k] == -2) {
				ssize_t r = read(0, in + inlen, MAX_REQ * 4 - inlen);
				/* Review 2, finding 11c: an interrupted read is not pi-guard's end. */
				if (r < 0 && (errno == EINTR || errno == EAGAIN)) continue;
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
				fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
				pid_t pid = 0;
				socklen_t pl = sizeof pid;
				if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &pl) != 0 || pid <= 0) {
					close(fd);
					continue;
				}
				int slot = -1, unasked = 0;
				for (int i = 0; i < MAX_CONN; i++) {
					if (conns[i].fd < 0) {
						if (slot < 0) slot = i;
					} else if (!conns[i].asked && !conns[i].closing && conns[i].pid == pid) {
						unasked++;
					}
				}
				/* Review 2, finding 8: with every slot taken, the connection that has waited longest without its request line
				 * makes room (closed, no line out), so idle connects from many pids cannot keep a member call out. */
				if (slot < 0 && unasked < MAX_UNASKED) {
					for (int i = 0; i < MAX_CONN; i++) {
						struct conn *o = &conns[i];
						if (o->fd >= 0 && !o->asked && !o->closing && (slot < 0 || o->deadline < conns[slot].deadline)) slot = i;
					}
					if (slot >= 0) conn_close(&conns[slot], 0);
				}
				if (slot < 0 || unasked >= MAX_UNASKED) {
					struct conn tmp = {.fd = fd};
					refuse(&tmp, "pi-guard: the door is busy; try again\n");
					if (tmp.fd >= 0) conn_close(&tmp, 0);
					continue;
				}
				conns[slot] = (struct conn){.fd = fd, .id = next++, .pid = pid, .start = start_of(pid), .deadline = now_ms() + IDLE_MS};
				socklen_t tl = sizeof conns[slot].token;
				conns[slot].has_token = getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &conns[slot].token, &tl) == 0 && tl == sizeof conns[slot].token;
			} else {
				struct conn *c = &conns[idx[k]];
				/* The slot may have closed, or been taken by a new connection, earlier in this round: its events are not this one's. */
				if (c->fd != p[k].fd) continue;
				if (c->fd >= 0 && (p[k].revents & POLLOUT)) conn_flush(c);
				if (c->fd >= 0 && (p[k].revents & (POLLIN | POLLHUP | POLLERR))) conn_read(c, markers, control);
			}
		}
	}
}

/* ---------- jobs (T24, D2): host only ---------- */
struct hit {
	int index;
	pid_t pid, ppid, pgid;
	unsigned long long start;
	char comm[2 * MAXCOMLEN + 1];
};

/* Exits 77 when guard-door itself runs in a sandbox (an error counts as sandboxed): a boxed caller never scans or kills. */
static void host_only(void) {
	if (sandbox_check(getpid(), NULL, SANDBOX_FILTER_NONE) != 0) exit(77);
}

/* Every user pid, sized with headroom and retried until the count fits. NULL on failure. */
static pid_t *all_pids(int *n) {
	for (int tries = 0; tries < 8; tries++) {
		int count = proc_listallpids(NULL, 0);
		if (count <= 0) return NULL;
		size_t cap = (size_t)count * 2 + 256;
		pid_t *p = calloc(cap, sizeof *p);
		if (!p) return NULL;
		int got = proc_listallpids(p, (int)(cap * sizeof *p));
		if (got > 0 && (size_t)got < cap) {
			*n = got;
			return p;
		}
		free(p);
	}
	return NULL;
}

/* The pids flagged by any marker, each with the first marker's index. -1 on failure. */
static int scan(const char *control, char **markers, int nm, struct hit **out) {
	int n = 0, k = 0;
	pid_t *pids = all_pids(&n);
	if (!pids) return -1;
	struct hit *h = calloc((size_t)n + 1, sizeof *h);
	if (!h) {
		free(pids);
		return -1;
	}
	uid_t me = getuid();
	pid_t self = getpid();
	for (int i = 0; i < n; i++) {
		pid_t pid = pids[i];
		if (pid <= 1 || pid == self) continue;
		struct proc_bsdinfo bi;
		if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi) continue;
		if (bi.pbi_uid != me || bi.pbi_ruid != me) continue;
		if (sandbox_check(pid, NULL, SANDBOX_FILTER_NONE) != 1) continue;
		if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, control) != 1) continue;
		for (int m = 0; m < nm; m++) {
			if (sandbox_check(pid, "file-write-data", SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT, markers[m]) != 0) continue;
			struct hit *x = &h[k++];
			x->index = m;
			x->pid = pid;
			x->ppid = (pid_t)bi.pbi_ppid;
			x->pgid = (pid_t)bi.pbi_pgid;
			x->start = (unsigned long long)bi.pbi_start_tvsec * 1000000ull + bi.pbi_start_tvusec;
			const char *name = bi.pbi_name[0] ? bi.pbi_name : bi.pbi_comm;
			snprintf(x->comm, sizeof x->comm, "%s", name);
			break;
		}
	}
	free(pids);
	*out = h;
	return k;
}

static void print_hits(const struct hit *h, int k) {
	for (int i = 0; i < k; i++) {
		char *c = b64enc((const unsigned char *)h[i].comm, strlen(h[i].comm));
		printf("%d\t%d\t%d\t%d\t%llu.%06llu\t%s\n", h[i].index, (int)h[i].pid, (int)h[i].ppid, (int)h[i].pgid, h[i].start / 1000000ull, h[i].start % 1000000ull, c ? c : "");
		free(c);
	}
	fflush(stdout);
}

static int flagged_any(pid_t pid, const char *control, char **markers, int nm) {
	for (int m = 0; m < nm; m++)
		if (flagged(pid, markers[m], control)) return 1;
	return 0;
}

/* One signal to one pid (never a group), only when that pid still names the process the scan found and still meets the
 * predicate: the start time is read before and after the predicate, right before the kill (pid reuse). */
static int signal_hit(const struct hit *h, int sig, const char *control, char **markers, int nm) {
	if (start_of(h->pid) != h->start) return 0;
	if (!flagged_any(h->pid, control, markers, nm)) return 0;
	if (start_of(h->pid) != h->start) return 0;
	return kill(h->pid, sig) == 0;
}

/* Exit 2 when the control or a marker is not a regular file of ours. */
static void places_ok(const char *control, char **markers, int nm) {
	if (!place_ok(control)) exit(2);
	for (int m = 0; m < nm; m++)
		if (!place_ok(markers[m])) exit(2);
}

static int scan_mode(const char *control, char **markers, int nm) {
	places_ok(control, markers, nm);
	struct hit *h = NULL;
	int k = scan(control, markers, nm, &h);
	if (k < 0) return 4;
	print_hits(h, k);
	free(h);
	return 0;
}

static void nap_ms(long ms) {
	struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
	while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

/* SIGTERM, the grace (polled every 50 ms), then up to 5 rounds of SIGKILL and a rescan. Prints what is still flagged;
 * 0 when nothing is, 3 when something is left, 4 when a scan failed. */
static int stop_mode(long grace, const char *control, char **markers, int nm) {
	places_ok(control, markers, nm);
	struct hit *h = NULL;
	int k = scan(control, markers, nm, &h);
	if (k < 0) return 4;
	for (int i = 0; i < k; i++) signal_hit(&h[i], SIGTERM, control, markers, nm);
	for (long waited = 0; k > 0 && waited < grace; waited += 50) {
		nap_ms(50);
		free(h);
		if ((k = scan(control, markers, nm, &h)) < 0) return 4;
	}
	for (int round = 0; k > 0 && round < 5; round++) {
		for (int i = 0; i < k; i++) signal_hit(&h[i], SIGKILL, control, markers, nm);
		nap_ms(100);
		free(h);
		if ((k = scan(control, markers, nm, &h)) < 0) return 4;
	}
	print_hits(h, k);
	free(h);
	return k ? 3 : 0;
}

/* "<sec>.<usec>" to microseconds; 0 when malformed. */
static unsigned long long parse_start(const char *s) {
	char *e;
	unsigned long long sec = strtoull(s, &e, 10);
	if (e == s || *e != '.' || strlen(e + 1) != 6) return 0;
	char *e2;
	unsigned long long usec = strtoull(e + 1, &e2, 10);
	if (*e2 || usec >= 1000000ull) return 0;
	return sec * 1000000ull + usec;
}

static pid_t parse_pid(const char *s) {
	char *e;
	long v = strtol(s, &e, 10);
	return (e == s || *e || v <= 1 || v > INT_MAX) ? 0 : (pid_t)v;
}

/* 0: that pid exists, has that start time and is not sandboxed. 1: gone (no such process, another start time, or
 * sandboxed). 4: unknown (any other error), never read as gone (review G1 F4.2). */
static int alive_mode(const char *spid, const char *sstart) {
	pid_t pid = parse_pid(spid);
	unsigned long long want = parse_start(sstart);
	if (!pid || !want) return 2;
	struct proc_bsdinfo bi;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) != (int)sizeof bi) {
		if (kill(pid, 0) != 0 && errno == ESRCH) return 1;
		return 4;
	}
	unsigned long long got = (unsigned long long)bi.pbi_start_tvsec * 1000000ull + bi.pbi_start_tvusec;
	if (got != want) return 1;
	int sb = sandbox_check(pid, NULL, SANDBOX_FILTER_NONE);
	if (sb == 0) return 0;
	if (sb == 1) return 1;
	return 4;
}

static int start_mode(const char *spid) {
	pid_t pid = parse_pid(spid);
	if (!pid) return 2;
	unsigned long long s = start_of(pid);
	if (!s) return 1;
	printf("%llu.%06llu\n", s / 1000000ull, s % 1000000ull);
	return 0;
}

/* ---------- client ---------- */
static int client(const char *prog, int argc, char **argv, int job) {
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
	size_t cap = strlen(run) + 2 + (job ? 5 : 0), len;
	for (int i = 0; i < argc; i++) cap += (strlen(i ? argv[i] : prog) + 2) / 3 * 4 + 2;
	char *req = malloc(cap + 4);
	if (!req) return 126;
	len = 0;
	if (!putf(req, cap + 4, &len, "%s%s", job ? "!job " : "", run)) return 126;
	for (int i = 0; i < argc; i++) {
		const char *s = i ? argv[i] : prog;
		char *e = b64enc((const unsigned char *)s, strlen(s));
		if (!e) return 126;
		int fit = putf(req, cap + 4, &len, " %s", e);
		free(e);
		if (!fit) return 126;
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
					/* Review 2, finding 11d. */
					if (!pathz) return 126;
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
	if (strcmp(base, "guard-door") != 0) return client(base, argc, argv, 0);
	if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
		printf("guard-door %s\n", GUARD_DOOR_HASH);
		return 0;
	}
	if (argc == 3 && strcmp(argv[1], "--check-run") == 0) return run_ok(argv[2], strlen(argv[2])) ? 0 : 1;
	if (argc == 2 && strcmp(argv[1], "--probe") == 0) {
		probe_peer_check(0);
		printf("%s\n", check_token ? "token" : "pid");
		return 0;
	}
	if (argc >= 4 && strcmp(argv[1], "--scan") == 0) return host_only(), scan_mode(argv[2], argv + 3, argc - 3);
	if (argc >= 5 && strcmp(argv[1], "--stop") == 0) {
		host_only();
		char *e;
		long grace = strtol(argv[2], &e, 10);
		if (e == argv[2] || *e || grace < 0 || grace > 600000) return 2;
		return stop_mode(grace, argv[3], argv + 4, argc - 4);
	}
	if (argc == 4 && strcmp(argv[1], "--alive") == 0) return host_only(), alive_mode(argv[2], argv[3]);
	if (argc == 3 && strcmp(argv[1], "--start") == 0) return host_only(), start_mode(argv[2]);
	/* A sixth word "pid" forces the pid check (tests of the fallback); pi-guard never passes it. */
	if ((argc == 5 || (argc == 6 && strcmp(argv[5], "pid") == 0)) && strcmp(argv[1], "--relay") == 0) return relay(argv[2], argv[3], argv[4], argc == 6);
	/* T24 P3.2 (D10, OQ9): a door job, its program as given (an absolute path stays one). */
	if (argc >= 3 && strcmp(argv[1], "--job") == 0 && argv[2][0] != '-' && argv[2][0]) return client(argv[2], argc - 2, argv + 2, 1);
	if (argc < 2 || argv[1][0] == '-') {
		fprintf(stderr, "usage: guard-door <program> [args...]\n");
		return 2;
	}
	const char *p = strrchr(argv[1], '/');
	return client(p ? p + 1 : argv[1], argc - 1, argv + 1, 0);
}
