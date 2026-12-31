/*
 * What getsockopt(SOL_LOCAL, LOCAL_PEERTOKEN) names on a connected Unix
 * socket, for scripts/vm/agent-probe.sh.
 *
 * The reader listens at a path. A connector, C, connects and reports its own
 * audit token, read with task_info. Then, each step ordered by the reader
 * over a pipe, the reader reads LOCAL_PEERTOKEN and LOCAL_PEERPID again and
 * says whose token it is:
 *   1. after the connect, before any message;
 *   2. after C's first message;
 *   3. after C forks a child, G, which holds the same connection, and before
 *      G sends; then after G's message;
 *   4. after C's next message;
 *   5. after C executes another program, keeping the connection, and before
 *      it sends; then after its message;
 *   6. after G's next message; after C, not G, reads a message the reader
 *      sent; after G sends again; and once G has ended and been reaped;
 *   7. once C has ended too.
 * Benign: one process tree of the account's own, one socket in a folder of
 * the probe's.
 *
 * Build: cc -Wall -O2 -o peertoken-probe peertoken-probe.c -lbsm
 * Usage: peertoken-probe SOCKET_PATH AFTER_EXEC_PROGRAM
 */
#include <bsm/libbsm.h>
#include <errno.h>
#include <libproc.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

struct who {
	pid_t pid;
	int version;
};

static struct who c_before, c_after, g_child;

static void self_token(struct who *w)
{
	audit_token_t t;
	mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
	if (task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&t, &n) != KERN_SUCCESS) {
		w->pid = -1;
		w->version = -1;
		return;
	}
	w->pid = audit_token_to_pid(t);
	w->version = audit_token_to_pidversion(t);
}

static void report(int fd, char tag, const struct who *w)
{
	char line[64];
	int n = snprintf(line, sizeof line, "%c %d %d\n", tag, (int)w->pid, w->version);
	if (write(fd, line, (size_t)n) != n)
		_exit(90);
}

/* The child side: each process waits for one-letter orders on its own pipe;
 * gorders is the read end of the pipe a forked G is to take its orders on. */
static void obey(int sock, int orders, int gorders, int reports, const char *after_exec, char self)
{
	char c;
	while (read(orders, &c, 1) == 1) {
		if (c == 's') {
			char m = self;
			if (write(sock, &m, 1) != 1)
				_exit(91);
		} else if (c == 'g') {
			char m;
			struct who none = {0, 0};
			if (read(sock, &m, 1) != 1)
				_exit(93);
			report(reports, 'D', &none);
		} else if (c == 'f') {
			pid_t p = fork();
			if (p == 0) {
				struct who w;
				self_token(&w);
				report(reports, 'G', &w);
				obey(sock, gorders, -1, reports, after_exec, 'g');
				_exit(0);
			}
		} else if (c == 'e') {
			char a[4][16];
			snprintf(a[0], 16, "%d", sock);
			snprintf(a[1], 16, "%d", orders);
			snprintf(a[2], 16, "%d", reports);
			snprintf(a[3], 16, "%d", gorders);
			execl(after_exec, after_exec, "--after-exec", a[0], a[1], a[2], a[3], (char *)NULL);
			_exit(92);
		} else if (c == 'r') {
			int st;
			while (waitpid(-1, &st, 0) > 0)
				;
			struct who w = {0, 0};
			report(reports, 'R', &w);
		} else if (c == 'x') {
			_exit(0);
		}
	}
	_exit(0);
}

static const char *whose(pid_t pid, int version)
{
	if (pid == g_child.pid && version == g_child.version)
		return "G, the child";
	if (pid == c_before.pid && version == c_before.version)
		return "C as it connected, before its exec";
	if (pid == c_after.pid && version == c_after.version)
		return "C after its exec";
	if (pid == c_before.pid)
		return "C's pid, another pid version";
	return "no process of the probe's";
}

static void look(int conn, const char *step)
{
	audit_token_t t;
	socklen_t len = sizeof t;
	pid_t peerpid = -1;
	socklen_t plen = sizeof peerpid;
	char path[PROC_PIDPATHINFO_MAXSIZE] = "";
	int e1 = 0, e2 = 0;
	memset(&t, 0, sizeof t);
	if (getsockopt(conn, SOL_LOCAL, LOCAL_PEERTOKEN, &t, &len) != 0)
		e1 = errno;
	if (getsockopt(conn, SOL_LOCAL, LOCAL_PEERPID, &peerpid, &plen) != 0)
		e2 = errno;
	if (e1) {
		printf("%-58s | LOCAL_PEERTOKEN failed: %s | LOCAL_PEERPID %d%s%s\n", step, strerror(e1), (int)peerpid, e2 ? " failed: " : "", e2 ? strerror(e2) : "");
		fflush(stdout);
		return;
	}
	pid_t tp = audit_token_to_pid(t);
	int tv = audit_token_to_pidversion(t);
	if (proc_pidpath(tp, path, sizeof path) <= 0)
		snprintf(path, sizeof path, "(no process)");
	printf("%-58s | token pid %d version %d: %s | program %s | LOCAL_PEERPID %d%s%s\n", step, (int)tp, tv, whose(tp, tv), path, (int)peerpid, e2 ? " failed: " : "", e2 ? strerror(e2) : "");
	fflush(stdout);
}

static int read_report(FILE *f, char want, struct who *w)
{
	char tag;
	int pid, version;
	if (fscanf(f, " %c %d %d", &tag, &pid, &version) != 3 || tag != want) {
		fprintf(stderr, "probe: expected report %c\n", want);
		return -1;
	}
	w->pid = pid;
	w->version = version;
	return 0;
}

static void take(int conn, char want)
{
	char c;
	if (read(conn, &c, 1) != 1 || c != want) {
		fprintf(stderr, "probe: expected message %c\n", want);
		exit(3);
	}
}

static void order(int fd, char c)
{
	if (write(fd, &c, 1) != 1)
		exit(4);
}

int main(int argc, char **argv)
{
	if (argc == 6 && strcmp(argv[1], "--after-exec") == 0) {
		int sock = atoi(argv[2]), orders = atoi(argv[3]), reports = atoi(argv[4]), gorders = atoi(argv[5]);
		struct who w;
		self_token(&w);
		report(reports, 'E', &w);
		obey(sock, orders, gorders, reports, "", 'c');
		return 0;
	}
	if (argc != 3) {
		fprintf(stderr, "usage: peertoken-probe SOCKET_PATH AFTER_EXEC_PROGRAM\n");
		return 2;
	}
	const char *path = argv[1];
	struct sockaddr_un sa;
	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	if (strlen(path) >= sizeof sa.sun_path)
		return 2;
	strcpy(sa.sun_path, path);
	unlink(path);
	int lsock = socket(AF_UNIX, SOCK_STREAM, 0);
	if (lsock < 0 || bind(lsock, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(lsock, 4) != 0) {
		perror("probe: listen");
		return 1;
	}
	/* Pipes: orders to C, orders to G, and reports back. */
	int oc[2], og[2], rp[2];
	if (pipe(oc) || pipe(og) || pipe(rp))
		return 1;
	signal(SIGPIPE, SIG_IGN);
	pid_t c = fork();
	if (c == 0) {
		close(lsock);
		close(oc[1]);
		close(og[1]);
		close(rp[0]);
		int s = socket(AF_UNIX, SOCK_STREAM, 0);
		if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof sa) != 0)
			_exit(80);
		struct who w;
		self_token(&w);
		report(rp[1], 'C', &w);
		obey(s, oc[0], og[0], rp[1], argv[2], 'c');
		_exit(0);
	}
	close(oc[0]);
	close(og[0]);
	close(rp[1]);
	FILE *reports = fdopen(rp[0], "r");
	int conn = accept(lsock, NULL, NULL);
	if (conn < 0)
		return 1;
	if (read_report(reports, 'C', &c_before))
		return 1;
	printf("C connected: pid %d version %d\n", (int)c_before.pid, c_before.version);
	look(conn, "1. after the connect, before any message");
	order(oc[1], 's');
	take(conn, 'c');
	look(conn, "2. after C's first message");
	order(oc[1], 'f');
	if (read_report(reports, 'G', &g_child))
		return 1;
	printf("G forked: pid %d version %d\n", (int)g_child.pid, g_child.version);
	look(conn, "3a. after C forks G, before G sends");
	order(og[1], 's');
	take(conn, 'g');
	look(conn, "3b. after G's message");
	order(oc[1], 's');
	take(conn, 'c');
	look(conn, "4. after C's next message");
	order(oc[1], 'e');
	if (read_report(reports, 'E', &c_after))
		return 1;
	printf("C executed %s: pid %d version %d\n", argv[2], (int)c_after.pid, c_after.version);
	look(conn, "5a. after C's exec, before it sends");
	order(oc[1], 's');
	take(conn, 'c');
	look(conn, "5b. after the executed C's message");
	order(og[1], 's');
	take(conn, 'g');
	look(conn, "6a. after G's next message");
	struct who r;
	if (write(conn, "r", 1) != 1)
		return 1;
	order(oc[1], 'g');
	if (read_report(reports, 'D', &r))
		return 1;
	look(conn, "6b. after the executed C reads, G the last to send");
	order(og[1], 's');
	take(conn, 'g');
	look(conn, "6c. after G sends again");
	order(og[1], 'x');
	order(oc[1], 'r');
	if (read_report(reports, 'R', &r))
		return 1;
	look(conn, "6d. after G, the last to use it, has ended and been reaped");
	order(oc[1], 'x');
	waitpid(c, NULL, 0);
	look(conn, "7. after C has ended too");
	close(conn);
	close(lsock);
	unlink(path);
	return 0;
}
