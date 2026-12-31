/*
 * Runs inside the guest: the upgrade check's watcher, which ends the probe of
 * the installer's own self-test, as a session of the same account could
 * (kill-probe-watch in upgrade.sh starts it as a stand-in session). A program,
 * not a shell loop: a probe's whole run is shorter than one pgrep's start.
 *
 * It signals a process only if all of this holds: it is of this account; its
 * program is PROBE; its parent, of this account too, is GUARD, run as
 * `self-test ... --daemon a` or `b`, which is how the installer asks of a new
 * guardd before it takes over; and that one's own parent is root's, as the
 * installer's sudo is and a login's shell is not. So a self-test run by hand,
 * and the installer's own of the guardd that is running, are left alone. One of
 * the old guardd by --daemon, which the installer asks before it hands back to
 * it, matches as well.
 * Benign: the probe holds no credential, and a session may end processes of its
 * own account anyway.
 *
 * It ends COUNT self-tests' probes, one of each, then ends. It always ends:
 * then, when the file STOP is there, or when SECONDS have passed.
 *
 * Usage: kill-probe GUARD PROBE COUNT SECONDS STOP
 * Prints "watching", then one line for each signal, by how the probe ended:
 *   landed PID of SELF-TEST'S PID slot S   by the signal
 *   late PID of ...                        by itself, before the signal took
 *   unseen PID of ...                      it was gone before that could be read
 *   refused PID of ...                     the signal was not let through
 * and last "ended: done", "ended: stopped" or "ended: out of time".
 */
#include <errno.h>
#include <libproc.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MOST 2048
#define MOST_COUNT 8
#define LONGEST 900

static struct kinfo_proc procs[MOST];
static char args[1024 * 1024];

/* The process PID as the kernel has it now, ended or not. */
static int read_one(pid_t pid, struct kinfo_proc *k) {
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
	size_t len = sizeof *k;
	return sysctl(mib, 4, k, &len, NULL, 0) == 0 && len >= sizeof *k && k->kp_proc.p_pid == pid;
}

static int runs(pid_t pid, const char *program) {
	char path[PROC_PIDPATHINFO_MAXSIZE];
	return proc_pidpath(pid, path, sizeof path) > 0 && strcmp(path, program) == 0;
}

/* The slot PID's self-test asks of, 'a' or 'b', or 0 if it is not one that
 * names a slot. */
static char slot_asked(pid_t pid) {
	int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
	size_t len = sizeof args - 1;
	int argc;
	if (sysctl(mib, 3, args, &len, NULL, 0) != 0 || len <= sizeof argc)
		return 0;
	args[len] = '\0';
	memcpy(&argc, args, sizeof argc);
	/* The count, the program's path, nuls, then each argument. */
	const char *at = args + sizeof argc, *end = args + len;
	at += strlen(at);
	while (at < end && *at == '\0')
		at++;
	int self_test = 0, next_is_slot = 0;
	for (int i = 0; i < argc && at < end; i++, at += strlen(at) + 1) {
		if (next_is_slot)
			return self_test && (strcmp(at, "a") == 0 || strcmp(at, "b") == 0) ? at[0] : 0;
		if (i == 1)
			self_test = strcmp(at, "self-test") == 0;
		next_is_slot = i > 1 && strcmp(at, "--daemon") == 0;
	}
	return 0;
}

/* How PID ended, once it has. Its parent looks for its end every 50 ms, and
 * until then the kernel keeps the status it ended with. */
static const char *how_ended(pid_t pid) {
	struct kinfo_proc k;
	for (int i = 0; i < 40000; i++) {
		if (!read_one(pid, &k))
			return "unseen";
		if (k.kp_proc.p_stat == SZOMB) {
			int status = k.kp_proc.p_xstat;
			return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL ? "landed" : "late";
		}
		usleep(50);
	}
	return "unseen";
}

static int number(const char *s, int most) {
	char *end;
	long n = strtol(s, &end, 10);
	return *s != '\0' && *end == '\0' && n > 0 && n <= most ? (int)n : 0;
}

int main(int argc, char **argv) {
	int count = argc == 6 ? number(argv[3], MOST_COUNT) : 0;
	int seconds = argc == 6 ? number(argv[4], LONGEST) : 0;
	if (count == 0 || seconds == 0 || argv[1][0] != '/' || argv[2][0] != '/') {
		fprintf(stderr, "usage: kill-probe GUARD PROBE COUNT SECONDS STOP\n");
		return 2;
	}
	const char *guard = argv[1], *probe = argv[2], *stop = argv[5];
	const char *name = strrchr(probe, '/') + 1, *parent_name = strrchr(guard, '/') + 1;
	uid_t me = geteuid();
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_UID, (int)me};
	pid_t hit[MOST_COUNT] = {0};
	int landed = 0;
	pid_t tried = 0;

	/* A second bound, the system's own, should the loop ever hang. */
	alarm((unsigned)seconds + 10);
	time_t until = time(NULL) + seconds;
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("watching\n");
	for (;;) {
		if (access(stop, F_OK) == 0) {
			printf("ended: stopped\n");
			return 0;
		}
		if (time(NULL) >= until) {
			printf("ended: out of time\n");
			return 0;
		}
		size_t len = sizeof procs;
		if (sysctl(mib, 4, procs, &len, NULL, 0) != 0) {
			usleep(1000);
			continue;
		}
		int near = 0;
		for (size_t i = 0; i < len / sizeof procs[0]; i++) {
			const struct extern_proc *p = &procs[i].kp_proc;
			if (strncmp(p->p_comm, parent_name, MAXCOMLEN) == 0)
				near = 1;
			if (strncmp(p->p_comm, name, MAXCOMLEN) != 0 || p->p_stat == SZOMB || (p->p_flag & P_WEXIT) || p->p_pid == tried)
				continue;
			pid_t pid = p->p_pid, of = procs[i].kp_eproc.e_ppid;
			int had = 0;
			for (int h = 0; h < landed; h++)
				had |= hit[h] == of;
			struct kinfo_proc parent, above;
			if (had || !runs(pid, probe) || !runs(of, guard) || !read_one(of, &parent) || parent.kp_eproc.e_ucred.cr_uid != me)
				continue;
			char slot = slot_asked(of);
			if (slot == 0 || !read_one(parent.kp_eproc.e_ppid, &above) || above.kp_eproc.e_ucred.cr_uid != 0)
				continue;
			tried = pid;
			const char *how = kill(pid, SIGKILL) == 0 ? how_ended(pid) : errno == ESRCH ? "late" : "refused";
			printf("%s %d of %d slot %c\n", how, (int)pid, (int)of, slot);
			if (strcmp(how, "landed") != 0)
				continue;
			hit[landed++] = of;
			if (landed == count) {
				printf("ended: done\n");
				return 0;
			}
		}
		/* No guard of this account's is running, so no probe is near. */
		if (!near)
			usleep(1000);
	}
}
