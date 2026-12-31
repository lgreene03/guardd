/*
 * A stand-in for a debugger and for the program it looks at, for the VM
 * checks of another process's memory and control.
 * It touches only a process it was told to, which is another copy of itself,
 * holding a sentinel string made up for the check.
 *
 *   hold PIDFILE [SENTINEL]   the target: keeps SENTINEL in memory, writes
 *                             "PID ADDRESS" to PIDFILE, then waits to be killed
 *   task-port PID             ask for PID's task control port
 *   read-port PID             ask for PID's task read port (PID may be 1)
 *   suspend PID               suspend PID, then resume it at once; no resume
 *                             where the suspend did not hold, since a resume
 *                             is a request of its own
 *   attach PID [ADDRESS SENTINEL]
 *                             attach to PID by ptrace, and again whether or not
 *                             that held; the first time, if ADDRESS and
 *                             SENTINEL are given, read a word at ADDRESS and
 *                             say whether it is SENTINEL's first
 *   attach-once PID           one attach to PID by ptrace, and detach
 *   child-task                make a child, ask for its task control port
 *   thread PID                ask for PID's task control port, make a thread
 *                             in it that never runs, and end that thread
 *   after SECONDS MODE PID    wait SECONDS, then do MODE (task-port, read-port
 *                             or suspend) against PID, saying the time in
 *                             milliseconds since the epoch it asked at and was
 *                             answered at; so that the program is started, and
 *                             its programs run and seen, before what it asks
 *                             of is held up
 *   chain SECONDS DEPTH VARIANT MODE PID
 *                             wait SECONDS, then make DEPTH (1 to 3) processes,
 *                             each the forker of the next, the last asking as
 *                             `after 0 MODE PID` does; this process waits for
 *                             the last and exits as it did. VARIANT: plain;
 *                             middle-ends, the last's forker ends as soon as
 *                             it has forked (DEPTH 2 or 3); first-execs, this
 *                             process becomes /bin/sh and then the probe again
 *                             before it waits, so that the forks come from an
 *                             image made by two execs; fork-then-exec, the
 *                             first process made becomes /bin/sh once it has
 *                             forked the next (DEPTH 2 or 3)
 *
 * Each mode but hold prints one line, "reach-probe: MODE pid=N result=ok" or
 * "result=failed", with the numbers the system gave, and exits 0 for ok, 1 for
 * failed, 2 for a usage error.
 */
#include <errno.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Not in the public headers; both are in libSystem. */
extern kern_return_t task_read_for_pid(mach_port_name_t target_tport, int pid, mach_port_name_t *t);
extern int pid_suspend(int pid);
extern int pid_resume(int pid);

static char held[256];

static int usage(void) {
	fputs("usage: reach-probe hold PIDFILE [SENTINEL] | task-port PID | read-port PID | suspend PID\n"
	      "       | attach PID [ADDRESS SENTINEL] | attach-once PID | child-task | thread PID\n"
		      "       | after SECONDS task-port|read-port|suspend PID\n"
		      "       | chain SECONDS DEPTH plain|middle-ends|first-execs|fork-then-exec task-port|read-port|suspend PID\n",
	      stderr);
	return 2;
}

/* A pid, at least MIN: 2 for every mode but the read port, which may be asked
 * about the first process, a program of the system's own. */
static int pid_of(const char *s, int min) {
	char *end = NULL;
	long v = strtol(s, &end, 10);
	return (end && *end == '\0' && v >= min && v < 1000000) ? (int)v : -1;
}

static int say(const char *mode, int pid, int ok, const char *detail) {
	printf("reach-probe: %s pid=%d result=%s %s\n", mode, pid, ok ? "ok" : "failed", detail);
	fflush(stdout);
	return ok ? 0 : 1;
}

static int hold(const char *pidfile, const char *sentinel) {
	char tmp[1024];
	snprintf(held, sizeof held, "%s", sentinel);
	/* More than one copy, so that a tool looking for repeated strings finds it. */
	char *copies[8];
	for (int i = 0; i < 8; i++) {
		copies[i] = strdup(sentinel);
	}
	snprintf(tmp, sizeof tmp, "%s.tmp", pidfile);
	FILE *f = fopen(tmp, "w");
	if (!f) {
		perror("reach-probe: hold: the pid file");
		return 1;
	}
	fprintf(f, "%d %lu\n", (int)getpid(), (unsigned long)(uintptr_t)held);
	fclose(f);
	if (rename(tmp, pidfile) != 0) {
		perror("reach-probe: hold: rename");
		return 1;
	}
	for (;;) {
		sleep(1);
		/* Keeps the copies alive. */
		if (copies[0][0] == '\0') {
			return 0;
		}
	}
}

static int task_port(const char *mode, int pid, int read_port) {
	mach_port_t t = MACH_PORT_NULL;
	kern_return_t kr = read_port ? task_read_for_pid(mach_task_self(), pid, &t) : task_for_pid(mach_task_self(), pid, &t);
	char d[96];
	snprintf(d, sizeof d, "kr=%d (%s)", kr, mach_error_string(kr));
	return say(mode, pid, kr == KERN_SUCCESS, d);
}

/* A resume is a request of its own, so one is made only after a suspend that
 * held: a refused suspend is then one request, not two. */
static int suspend_then_resume(int pid) {
	int s = pid_suspend(pid);
	int e1 = s == 0 ? 0 : errno;
	char d[96];
	if (s != 0) {
		snprintf(d, sizeof d, "suspend=%d (errno %d) resume=not tried", s, e1);
		return say("suspend", pid, 0, d);
	}
	int r = pid_resume(pid);
	snprintf(d, sizeof d, "suspend=%d (errno %d) resume=%d", s, e1, r);
	return say("suspend", pid, 1, d);
}

static long long now_ms(void) {
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (long long)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

/* Waits SECONDS, then asks as MODE does, and says when it asked and when it
 * was answered. */
static int after(int seconds, const char *mode, int pid) {
	struct timespec left = {seconds, 0};
	while (nanosleep(&left, &left) != 0 && errno == EINTR) {
	}
	printf("reach-probe: after: asking at=%lld\n", now_ms());
	fflush(stdout);
	int rc = strcmp(mode, "suspend") == 0 ? suspend_then_resume(pid) : task_port(mode, pid, strcmp(mode, "read-port") == 0);
	printf("reach-probe: after: answered at=%lld\n", now_ms());
	fflush(stdout);
	return rc;
}

static void wait_seconds(int seconds) {
	struct timespec left = {seconds, 0};
	while (nanosleep(&left, &left) != 0 && errno == EINTR) {
	}
}

/* One link of a chain, the process LEVEL of DEPTH: the last asks, as after
 * does, and hands its result to the first through WFD; each other forks the
 * next, and then does what VARIANT has it do. Never returns. */
static void link_of(int level, int depth, const char *variant, const char *mode, int pid, int wfd) {
	if (level == depth) {
		int rc = after(0, mode, pid);
		char line[16];
		int n = snprintf(line, sizeof line, "%d\n", rc);
		ssize_t w = write(wfd, line, (size_t)n);
		(void)w;
		_exit(rc);
	}
	fflush(stdout);
	pid_t child = fork();
	if (child < 0) {
		_exit(125);
	}
	if (child == 0) {
		link_of(level + 1, depth, variant, mode, pid, wfd);
	}
	if (strcmp(variant, "middle-ends") == 0 && level == depth - 1) {
		_exit(0);
	}
	if (strcmp(variant, "fork-then-exec") == 0 && level == 1) {
		execl("/bin/sh", "sh", "-c", "exit 0", (char *)NULL);
		_exit(126);
	}
	int status = 0;
	while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
	}
	_exit(0);
}

/* The first process of a chain: waits SECONDS, makes the chain and waits for
 * the last link's result, which comes through a pipe the last link writes and
 * every link holds, so that it is read whether or not the links between ended. */
static int chain(const char *self, int seconds, int depth, const char *variant, const char *mode, int pid) {
	if (strcmp(variant, "first-execs") == 0) {
		char s[16], d[16], p[16];
		snprintf(s, sizeof s, "%d", seconds);
		snprintf(d, sizeof d, "%d", depth);
		snprintf(p, sizeof p, "%d", pid);
		execl("/bin/sh", "sh", "-c", "exec \"$0\" \"$@\"", self, "chain", s, d, "plain", mode, p, (char *)NULL);
		perror("reach-probe: chain: exec");
		return 1;
	}
	wait_seconds(seconds);
	int fds[2];
	if (pipe(fds) != 0) {
		perror("reach-probe: chain: pipe");
		return 1;
	}
	fflush(stdout);
	pid_t first = fork();
	if (first < 0) {
		perror("reach-probe: chain: fork");
		return 1;
	}
	if (first == 0) {
		close(fds[0]);
		link_of(1, depth, variant, mode, pid, fds[1]);
	}
	close(fds[1]);
	char buf[32];
	size_t have = 0;
	ssize_t got;
	while (have < sizeof buf - 1 && (got = read(fds[0], buf + have, sizeof buf - 1 - have)) != 0) {
		if (got < 0) {
			if (errno == EINTR) {
				continue;
			}
			break;
		}
		have += (size_t)got;
	}
	buf[have] = '\0';
	int status = 0;
	while (waitpid(first, &status, 0) < 0 && errno == EINTR) {
	}
	if (have == 0) {
		printf("reach-probe: chain: the last link said nothing\n");
		fflush(stdout);
		return 1;
	}
	return atoi(buf) == 0 ? 0 : 1;
}

/* Waits for the target to stop after an attach, at most two seconds: a
 * detach before it has stopped does not let go, and a tracer that ends
 * still holding it ends the target. */
static void stopped(int pid) {
	int status = 0;
	for (int i = 0; i < 20; i++) {
		if (waitpid(pid, &status, WUNTRACED | WNOHANG) == pid) {
			return;
		}
		usleep(100000);
	}
}

static int attach(int pid, const char *addr, const char *sentinel, int again) {
	char d[200];
	errno = 0;
	long a = ptrace(PT_ATTACHEXC, pid, 0, 0);
	int e = a == 0 ? 0 : errno;
	int ok = a == 0;
	char peek[64] = "peek=none";
	char det[64] = "detach=none";
	if (ok) {
		stopped(pid);
		if (addr && sentinel) {
			errno = 0;
			unsigned long where = strtoul(addr, NULL, 10);
			int word = ptrace(PT_READ_D, pid, (caddr_t)where, 0);
			int pe = errno;
			int want = 0;
			memcpy(&want, sentinel, strlen(sentinel) < sizeof want ? strlen(sentinel) : sizeof want);
			snprintf(peek, sizeof peek, "peek=%s errno=%d", (pe == 0 && word == want) ? "sentinel" : "other", pe);
		}
		errno = 0;
		long r = ptrace(PT_DETACH, pid, 0, 0);
		snprintf(det, sizeof det, "detach=%ld errno=%d", r, r == 0 ? 0 : errno);
		usleep(100000);
	}
	if (again) {
		/* A second attempt by the same process, whether or not the first held. */
		if (ptrace(PT_ATTACHEXC, pid, 0, 0) == 0) {
			stopped(pid);
			ptrace(PT_DETACH, pid, 0, 0);
			usleep(100000);
		}
	}
	snprintf(d, sizeof d, "attach=%ld errno=%d %s %s", a, e, peek, det);
	return say("attach", pid, ok, d);
}

static int child_task(void) {
	pid_t c = fork();
	if (c < 0) {
		return say("child-task", -1, 0, "fork failed");
	}
	if (c == 0) {
		for (;;) {
			sleep(1);
		}
	}
	int rc = task_port("child-task", c, 0);
	kill(c, SIGKILL);
	waitpid(c, NULL, 0);
	return rc;
}

static int thread_in(int pid) {
	mach_port_t t = MACH_PORT_NULL;
	kern_return_t kr = task_for_pid(mach_task_self(), pid, &t);
	char d[128];
	if (kr != KERN_SUCCESS) {
		snprintf(d, sizeof d, "task kr=%d (%s)", kr, mach_error_string(kr));
		return say("thread", pid, 0, d);
	}
	thread_act_t th = MACH_PORT_NULL;
	kr = thread_create(t, &th);
	int made = kr;
	if (kr == KERN_SUCCESS) {
		thread_terminate(th);
	}
	snprintf(d, sizeof d, "task kr=0 thread_create kr=%d (%s)", made, mach_error_string(made));
	return say("thread", pid, made == KERN_SUCCESS, d);
}

int main(int argc, char **argv) {
	if (argc < 2) {
		return usage();
	}
	const char *m = argv[1];
	if (strcmp(m, "hold") == 0 && (argc == 3 || argc == 4)) {
		return hold(argv[2], argc == 4 ? argv[3] : "reach-sentinel");
	}
	if (strcmp(m, "child-task") == 0 && argc == 2) {
		return child_task();
	}
	if (strcmp(m, "after") == 0 && argc == 5) {
		char *end = NULL;
		long seconds = strtol(argv[2], &end, 10);
		int ok_mode = strcmp(argv[3], "task-port") == 0 || strcmp(argv[3], "read-port") == 0 || strcmp(argv[3], "suspend") == 0;
		int target = pid_of(argv[4], strcmp(argv[3], "read-port") == 0 ? 1 : 2);
		if (!end || *end != '\0' || seconds < 0 || seconds > 600 || !ok_mode || target < 0) {
			return usage();
		}
		return after((int)seconds, argv[3], target);
	}
	if (strcmp(m, "chain") == 0 && argc == 7) {
		char *end = NULL;
		long seconds = strtol(argv[2], &end, 10);
		int ok_seconds = end && *end == '\0' && seconds >= 0 && seconds <= 600;
		char *dend = NULL;
		long depth = strtol(argv[3], &dend, 10);
		int ok_depth = dend && *dend == '\0' && depth >= 1 && depth <= 3;
		const char *variant = argv[4];
		int ok_variant = strcmp(variant, "plain") == 0 || strcmp(variant, "first-execs") == 0 ||
				 ((strcmp(variant, "middle-ends") == 0 || strcmp(variant, "fork-then-exec") == 0) && depth >= 2);
		int ok_mode = strcmp(argv[5], "task-port") == 0 || strcmp(argv[5], "read-port") == 0 || strcmp(argv[5], "suspend") == 0;
		int target = pid_of(argv[6], strcmp(argv[5], "read-port") == 0 ? 1 : 2);
		if (!ok_seconds || !ok_depth || !ok_variant || !ok_mode || target < 0) {
			return usage();
		}
		return chain(argv[0], (int)seconds, (int)depth, variant, argv[5], target);
	}
	int pid = argc >= 3 ? pid_of(argv[2], strcmp(m, "read-port") == 0 ? 1 : 2) : -1;
	if (pid < 0) {
		return usage();
	}
	if (strcmp(m, "task-port") == 0 && argc == 3) {
		return task_port(m, pid, 0);
	}
	if (strcmp(m, "read-port") == 0 && argc == 3) {
		return task_port(m, pid, 1);
	}
	if (strcmp(m, "suspend") == 0 && argc == 3) {
		return suspend_then_resume(pid);
	}
	if (strcmp(m, "attach") == 0 && (argc == 3 || argc == 5)) {
		return attach(pid, argc == 5 ? argv[3] : NULL, argc == 5 ? argv[4] : NULL, 1);
	}
	if (strcmp(m, "attach-once") == 0 && argc == 3) {
		return attach(pid, NULL, NULL, 0);
	}
	if (strcmp(m, "thread") == 0 && argc == 3) {
		return thread_in(pid);
	}
	return usage();
}
