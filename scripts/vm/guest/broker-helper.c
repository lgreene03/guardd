/*
 * A stand-in for the one process guard-broker's own asker asks guardd
 * about (scripts/vm/broker-answer-check.sh). Connects to the asker's
 * own listening socket, sends its one-line label, then blocks until the
 * asker releases it, so it stays alive long enough to be asked about.
 *
 * Build: cc -Wall -Wextra -Werror -o broker-helper broker-helper.c
 *        cc -Wall -Wextra -Werror -DIMPOSTOR -o broker-helper-impostor broker-helper.c
 * Then: codesign --force --sign - --identifier local.guard.stand-in-helper broker-helper
 *       and the impostor build with the SAME identifier (the "ad hoc
 *       signed copy named not Guard's own" case): only its compiled
 *       content, and so its cdhash, genuinely differs.
 *
 * Usage: broker-helper SOCK LABEL [--trace-me]
 */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef IMPOSTOR
#define PROGRAM_KIND "impostor"
#else
#define PROGRAM_KIND "ordinary"
#endif

int main(int argc, char **argv)
{
	if (argc != 3 && argc != 4) {
		fprintf(stderr, "usage (%s): broker-helper SOCK LABEL [--trace-me]\n", PROGRAM_KIND);
		return 2;
	}
	int trace_me = argc == 4 && strcmp(argv[3], "--trace-me") == 0;
	if (argc == 4 && !trace_me) {
		fprintf(stderr, "usage (%s): broker-helper SOCK LABEL [--trace-me]\n", PROGRAM_KIND);
		return 2;
	}
	const char *sock_path = argv[1];
	const char *label = argv[2];
	signal(SIGPIPE, SIG_IGN);
	if (trace_me)
		ptrace(PT_TRACE_ME, 0, (caddr_t)0, 0);

	struct sockaddr_un sa;
	memset(&sa, 0, sizeof sa);
	sa.sun_family = AF_UNIX;
	if (strlen(sock_path) >= sizeof sa.sun_path) {
		fprintf(stderr, "broker-helper: %s is too long for a socket path\n", sock_path);
		return 2;
	}
	strcpy(sa.sun_path, sock_path);

	int s = -1;
	/* The asker may not have bound and listened yet: a bounded retry,
	 * never an unbounded one. Ten seconds, not two, since an asker
	 * started through a stand-in session (agent-sh, sudo, and Guard's
	 * own session tagging all ahead of it) can take meaningfully longer
	 * to reach listen() than one run directly (seen live: R3's own
	 * case needed more than 2s on a VM at rest). */
	for (int i = 0; i < 500; i++) {
		s = socket(AF_UNIX, SOCK_STREAM, 0);
		if (s >= 0 && connect(s, (struct sockaddr *)&sa, sizeof sa) == 0)
			break;
		if (s >= 0)
			close(s);
		s = -1;
		usleep(20000);
	}
	if (s < 0) {
		fprintf(stderr, "broker-helper: could not connect to %s\n", sock_path);
		return 1;
	}

	char line[256];
	int n = snprintf(line, sizeof line, "%s\n", label);
	if (n < 0 || (size_t)n >= sizeof line || write(s, line, (size_t)n) != n) {
		fprintf(stderr, "broker-helper: could not send the label\n");
		return 1;
	}

	/* Blocks here until the asker releases it or closes. */
	char release;
	ssize_t rd = read(s, &release, 1);
	(void)rd;
	close(s);
	return 0;
}
