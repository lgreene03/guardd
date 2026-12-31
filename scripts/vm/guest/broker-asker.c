/*
 * A stand-in for guard-broker's own asker (scripts/vm/broker-answer-check.sh).
 * Each run answers one case. It listens once on a
 * Unix socket a caller names, accepts one helper connection, reads the
 * helper's one-line label, reads the helper's own code-signing facts
 * directly from the kernel (an independent control beside guardd's own
 * answer: a mismatch then points at guardd, not at this check's own
 * setup), then connects to guardd's broker answer socket, asks about the
 * helper's audit token, and reports what came back. Writes one byte back
 * to the helper once it is done, so the helper can end.
 *
 * Build: cc -Wall -Wextra -Werror -o broker-asker broker-asker.c -lbsm
 *        cc -Wall -Wextra -Werror -DIMPOSTOR -o broker-asker-impostor broker-asker.c -lbsm
 * Then: codesign --force --sign - --identifier local.guard.stand-in-broker broker-asker
 *       (the impostor build signed the same way, with the same
 *       identifier: only its compiled content, and so its cdhash, differs)
 *
 * Usage: broker-asker SOCK [--trace-me]
 *   One line to standard output:
 *     LABEL helper_pid=PID asker_ruid=RUID asker_euid=EUID
 *     helper_status=0xFLAGS helper_cdhash=HEX40 OUTCOME
 *   OUTCOME is "answered JSON", "closed-unread MS" or
 *   "connect-failed errno=N".
 */
#include <bsm/libbsm.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef IMPOSTOR
#define PROGRAM_KIND "impostor"
#else
#define PROGRAM_KIND "ordinary"
#endif

/* Not in any public header, the same private syscall `policy::Code`'s own
 * kernel reads use (crates/sockets/src/lib.rs's csops_audittoken), read
 * here directly since this program has no Rust runtime to call into. */
extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#define CS_OPS_STATUS 0
#define CS_OPS_CDHASH 5

#define BROKER_SOCK "/var/run/guard/broker.sock"

static double now_ms(void)
{
	struct timeval t;
	gettimeofday(&t, NULL);
	return t.tv_sec * 1000.0 + t.tv_usec / 1000.0;
}

/* One line from fd into buf (capped at cap - 1, NUL terminated, the
 * newline itself dropped). 1 on a whole line, 0 on EOF with nothing read,
 * -1 on a read error. */
static int read_line(int fd, char *buf, size_t cap)
{
	size_t n = 0;
	while (n + 1 < cap) {
		char c;
		ssize_t r = read(fd, &c, 1);
		if (r < 0)
			return -1;
		if (r == 0)
			return n == 0 ? 0 : 1;
		if (c == '\n')
			break;
		buf[n++] = c;
	}
	buf[n] = '\0';
	return 1;
}

int main(int argc, char **argv)
{
	if (argc != 2 && argc != 3) {
		fprintf(stderr, "usage (%s): broker-asker SOCK [--trace-me]\n", PROGRAM_KIND);
		return 2;
	}
	int trace_me = argc == 3 && strcmp(argv[2], "--trace-me") == 0;
	if (argc == 3 && !trace_me) {
		fprintf(stderr, "usage (%s): broker-asker SOCK [--trace-me]\n", PROGRAM_KIND);
		return 2;
	}
	const char *sock_path = argv[1];
	signal(SIGPIPE, SIG_IGN);
	if (trace_me)
		ptrace(PT_TRACE_ME, 0, (caddr_t)0, 0);

	struct sockaddr_un sa;
	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	if (strlen(sock_path) >= sizeof sa.sun_path) {
		fprintf(stderr, "broker-asker: %s is too long for a socket path\n", sock_path);
		return 2;
	}
	strcpy(sa.sun_path, sock_path);
	unlink(sock_path);
	int l = socket(AF_UNIX, SOCK_STREAM, 0);
	if (l < 0 || bind(l, (struct sockaddr *)&sa, sizeof sa) != 0) {
		perror("broker-asker: bind");
		return 1;
	}
	/* Before listen, so no connection is ever accepted at any mode but
	 * this one. */
	if (chmod(sock_path, 0666) != 0 || listen(l, 1) != 0) {
		perror("broker-asker: listen");
		return 1;
	}
	int h = accept(l, NULL, NULL);
	if (h < 0) {
		perror("broker-asker: accept");
		return 1;
	}
	char label[256];
	if (read_line(h, label, sizeof label) <= 0) {
		fprintf(stderr, "broker-asker: the helper sent no label\n");
		return 1;
	}

	audit_token_t tok;
	socklen_t tlen = sizeof tok;
	memset(&tok, 0, sizeof tok);
	if (getsockopt(h, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &tlen) != 0) {
		perror("broker-asker: LOCAL_PEERTOKEN");
		return 1;
	}
	pid_t helper_pid = audit_token_to_pid(tok);

	/* The helper's own code-signing facts, read independently of
	 * guardd's own answer, straight from the kernel by pid. */
	uint32_t status = 0;
	csops(helper_pid, CS_OPS_STATUS, &status, sizeof status);
	unsigned char cdhash[20];
	memset(cdhash, 0, sizeof cdhash);
	csops(helper_pid, CS_OPS_CDHASH, cdhash, sizeof cdhash);
	char cdhash_hex[41];
	for (int i = 0; i < 20; i++)
		snprintf(cdhash_hex + i * 2, 3, "%02x", cdhash[i]);

	char outcome[2048];
	int bs = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un ba;
	memset(&ba, 0, sizeof ba);
	ba.sun_family = AF_UNIX;
	strcpy(ba.sun_path, BROKER_SOCK);
	if (bs < 0 || connect(bs, (struct sockaddr *)&ba, sizeof ba) != 0) {
		snprintf(outcome, sizeof outcome, "connect-failed errno=%d", errno);
	} else {
		struct timeval rcv_timeout = {.tv_sec = 5, .tv_usec = 0};
		setsockopt(bs, SOL_SOCKET, SO_RCVTIMEO, &rcv_timeout, sizeof rcv_timeout);
		char ask[256];
		int n = snprintf(ask, sizeof ask, "{\"op\":\"identity\",\"token\":[%u,%u,%u,%u,%u,%u,%u,%u]}\n", tok.val[0], tok.val[1],
		                  tok.val[2], tok.val[3], tok.val[4], tok.val[5], tok.val[6], tok.val[7]);
		double began = now_ms();
		if (write(bs, ask, (size_t)n) != n) {
			/* The peer has already gone: the same "closed, unread"
			 * case as an EOF on the read below, just discovered at
			 * write time instead (SIGPIPE is ignored above). */
			snprintf(outcome, sizeof outcome, "closed-unread %.0f", now_ms() - began);
		} else {
			char line[2048];
			size_t got = 0;
			for (;;) {
				char c;
				ssize_t r = read(bs, &c, 1);
				if (r <= 0)
					break;
				if (c == '\n')
					break;
				if (got + 1 < sizeof line)
					line[got++] = c;
			}
			line[got] = '\0';
			double took = now_ms() - began;
			if (got > 0)
				snprintf(outcome, sizeof outcome, "answered %s", line);
			else
				snprintf(outcome, sizeof outcome, "closed-unread %.0f", took);
		}
	}
	if (bs >= 0)
		close(bs);

	printf("%s helper_pid=%d asker_ruid=%d asker_euid=%d helper_status=0x%x helper_cdhash=%s %s\n", label, (int)helper_pid,
	       (int)getuid(), (int)geteuid(), status, cdhash_hex, outcome);
	fflush(stdout);

	char release = 'r';
	ssize_t wr = write(h, &release, 1);
	(void)wr;
	close(h);
	close(l);
	unlink(sock_path);
	return 0;
}
