// A stand-in for Guard's credential rule on Linux, for the spike's second
// and third questions. Run as root. It marks each
// file CONFIG names for fanotify's permission events and decides each open:
// a process outside the session is let through; a process in the session
// is refused, unless the file names a consumer and the process passes the
// consumer test. For the spike a session is every process in a PID
// namespace other than this program's own, which `session.sh` makes; a real
// Guard would tag sessions by lineage, as it does on macOS.
//
// The consumer test, made as root against the running process:
//  - its image, /proc/PID/exe judged by device and inode, is one that
//    bind-consumers.sh bound to that consumer, unchanged since (its ctime);
//  - it has no tracer (TracerPid in /proc/PID/status);
//  - every place a loader variable that can load other code into it names
//    (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT, from ld.so(8)) is root's
//    alone, as below; a program may set one for itself, as the AWS CLI's
//    own launcher sets LD_LIBRARY_PATH to its folder;
//  - every file it maps executable is root's alone: the mapped file itself
//    (/proc/PID/map_files) is owned by root and writable by no one else, and
//    so is every folder above it.
//
// CONFIG lines (others, and those starting with '#', are ignored):
//   protect PATH CONSUMER    (CONSUMER is - when no program may open it)
//   image CONSUMER DEV INO CTIME PATH
// It stops when STOPFILE exists. With --try-proc it only reports whether
// fanotify will take a permission mark on a file in /proc, and exits.
//
// Build: cc -O2 -Wall -o cred-guard cred-guard.c
// Run:   sudo ./cred-guard CONFIG STOPFILE > guard.log &
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct protect {
    char path[PATH_MAX];
    char consumer[64];
    dev_t dev;
    ino_t ino;
};
struct image {
    char consumer[64];
    unsigned long long dev, ino;
    long long ctime;
    char path[PATH_MAX];
};

static struct protect protects[32];
static int nprotect;
static struct image images[64];
static int nimage;
static char own_ns[64];
static char big[1 << 20];

static long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000L + t.tv_nsec;
}

static ssize_t read_file(const char *path, char *buf, size_t size) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < size - 1) {
        ssize_t n = read(fd, buf + got, size - 1 - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = 0;
    return (ssize_t)got;
}

static void append(char *why, size_t size, const char *fmt, ...) {
    size_t used = strlen(why);
    if (used && used < size - 2) {
        strcpy(why + used, "; ");
        used += 2;
    }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why + used, size - used, fmt, ap);
    va_end(ap);
}

// Whether `path` (absolute) and every folder above it belong to root and
// are writable by no one else. If not, says why in `why`, of `what`.
static int root_chain(const char *path, const char *what, char *why, size_t size) {
    char at[PATH_MAX];
    snprintf(at, sizeof at, "%s", path);
    for (;;) {
        struct stat st = {0};
        if (stat(at, &st) != 0 || st.st_uid != 0 || (st.st_mode & 022)) {
            append(why, size, "%s %s: %s is owned by uid %u, mode %o", what, path, at, st.st_uid, st.st_mode & 07777);
            return 0;
        }
        if (!strcmp(at, "/")) return 1;
        char *slash = strrchr(at, '/');
        if (!slash) return 1;
        if (slash == at) slash[1] = 0;
        else *slash = 0;
    }
}

// Whether `path` names the file `st` (same device and inode), and it and
// every folder above it are root's alone.
static int root_only(const char *path, const struct stat *st, char *why, size_t size) {
    struct stat at;
    if (stat(path, &at) != 0 || at.st_dev != st->st_dev || at.st_ino != st->st_ino) {
        append(why, size, "%s here is not the file it maps", path);
        return 0;
    }
    return root_chain(path, "it maps", why, size);
}

// Whether every entry of a loader variable's value names a place that is
// root's alone, so that whatever the loader finds there only root could
// have put there. An empty entry names the current folder, and ld.so(8)'s
// $ORIGIN-style tokens cannot be judged, so both fail.
static int loader_value_ok(const char *name, const char *value, char *why, size_t size) {
    char copy[4096], what[64];
    snprintf(copy, sizeof copy, "%s", value);
    snprintf(what, sizeof what, "it was started with %s naming", name);
    int ok = 1;
    const char *seps = strcmp(name, "LD_PRELOAD") ? ":" : ": ";
    char *start = copy;
    for (;;) {
        size_t len = strcspn(start, seps);
        char saved = start[len];
        start[len] = 0;
        if (!*start || *start != '/' || strchr(start, '$')) {
            append(why, size, "%s \"%s\", which cannot be judged", what, start);
            ok = 0;
        } else if (!root_chain(start, what, why, size)) {
            ok = 0;
        }
        if (!saved) break;
        start += len + 1;
    }
    return ok;
}

static int consumer_test(pid_t pid, const char *consumer, char *why, size_t size) {
    char path[128];
    struct stat st;
    int ok = 1;
    snprintf(path, sizeof path, "/proc/%d/exe", (int)pid);
    if (stat(path, &st) != 0) {
        append(why, size, "its image cannot be read");
        return 0;
    }
    const struct image *bound = NULL;
    for (int i = 0; i < nimage; i++)
        if (!strcmp(images[i].consumer, consumer) && images[i].dev == (unsigned long long)st.st_dev &&
            images[i].ino == (unsigned long long)st.st_ino)
            bound = &images[i];
    if (!bound) {
        ok = 0;
        append(why, size, "its image (device %llu, inode %llu, owner uid %u) is not one bound to %s",
               (unsigned long long)st.st_dev, (unsigned long long)st.st_ino, st.st_uid, consumer);
    } else if ((long long)st.st_ctime != bound->ctime) {
        ok = 0;
        append(why, size, "its image %s changed after it was bound", bound->path);
    }

    snprintf(path, sizeof path, "/proc/%d/status", (int)pid);
    if (read_file(path, big, sizeof big) > 0) {
        char *t = strstr(big, "\nTracerPid:");
        int tracer = 0;
        if (t) sscanf(t + 11, "%d", &tracer);
        if (tracer) {
            ok = 0;
            append(why, size, "it is traced by pid %d", tracer);
        }
    }

    snprintf(path, sizeof path, "/proc/%d/environ", (int)pid);
    ssize_t len = read_file(path, big, sizeof big);
    static const char *const loaders[] = {"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", NULL};
    for (ssize_t at = 0; at < len; at += (ssize_t)strlen(big + at) + 1)
        for (int l = 0; loaders[l]; l++) {
            size_t n = strlen(loaders[l]);
            if (strncmp(big + at, loaders[l], n) || big[at + (ssize_t)n] != '=') continue;
            const char *value = big + at + n + 1;
            if (loader_value_ok(loaders[l], value, why, size))
                append(why, size, "its %s=%s names only places that are root's alone", loaders[l], value);
            else
                ok = 0;
        }

    snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);
    len = read_file(path, big, sizeof big);
    char last[PATH_MAX] = "";
    for (char *line = big; len > 0 && *line;) {
        char *end = strchr(line, '\n');
        if (end) *end = 0;
        unsigned long start, stop;
        char perms[8];
        int path_at = 0;
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %n", &start, &stop, perms, &path_at) == 3 && path_at &&
            perms[2] == 'x' && line[path_at] == '/' && strcmp(line + path_at, last)) {
            const char *mapped = line + path_at;
            snprintf(last, sizeof last, "%s", mapped);
            struct stat ms;
            char link[128];
            snprintf(link, sizeof link, "/proc/%d/map_files/%lx-%lx", (int)pid, start, stop);
            if (strstr(mapped, " (deleted)") || stat(link, &ms) != 0) {
                ok = 0;
                append(why, size, "it maps %s, which cannot be judged", mapped);
            } else if (!root_only(mapped, &ms, why, size)) {
                ok = 0;
            }
        }
        if (!end) break;
        line = end + 1;
    }
    return ok;
}

static void decide(int fan_fd, const struct fanotify_event_metadata *m) {
    long t0 = now_ns();
    struct stat st;
    const struct protect *p = NULL;
    if (fstat(m->fd, &st) == 0)
        for (int i = 0; i < nprotect; i++)
            if (protects[i].dev == st.st_dev && protects[i].ino == st.st_ino) p = &protects[i];
    char path[64], ns[64] = "", exe[PATH_MAX] = "";
    snprintf(path, sizeof path, "/proc/%d/ns/pid", (int)m->pid);
    ssize_t n = readlink(path, ns, sizeof ns - 1);
    ns[n > 0 ? n : 0] = 0;
    snprintf(path, sizeof path, "/proc/%d/exe", (int)m->pid);
    n = readlink(path, exe, sizeof exe - 1);
    exe[n > 0 ? n : 0] = 0;
    // Its parent, for the record.
    char stat_buf[1024], parent_exe[PATH_MAX] = "?";
    int ppid = 0;
    snprintf(path, sizeof path, "/proc/%d/stat", (int)m->pid);
    if (read_file(path, stat_buf, sizeof stat_buf) > 0) {
        char *close_paren = strrchr(stat_buf, ')');
        if (close_paren) sscanf(close_paren + 2, "%*c %d", &ppid);
    }
    snprintf(path, sizeof path, "/proc/%d/exe", ppid);
    n = readlink(path, parent_exe, sizeof parent_exe - 1);
    if (n > 0) parent_exe[n] = 0;
    int in_session = !ns[0] || strcmp(ns, own_ns) != 0;
    int allow;
    char why[4096] = "";
    if (!in_session) {
        allow = 1;
    } else if (p && strcmp(p->consumer, "-")) {
        allow = consumer_test(m->pid, p->consumer, why, sizeof why);
        if (allow) append(why, sizeof why, "it passes the consumer test for %s", p->consumer);
    } else {
        allow = 0;
        append(why, sizeof why, "no program may open it from a session");
    }
    struct fanotify_response r = {.fd = m->fd, .response = allow ? FAN_ALLOW : FAN_DENY};
    if (write(fan_fd, &r, sizeof r) != sizeof r) perror("response");
    printf("open of %s by pid %d (%s; parent %d, %s), %s: %s%s%s [%.1f us]\n", p ? p->path : "?", (int)m->pid,
           exe[0] ? exe : "?", ppid, parent_exe, in_session ? "in the session" : "outside the session",
           allow ? "allowed" : "REFUSED", why[0] ? ", " : "", why, (double)(now_ns() - t0) / 1000.0);
    fflush(stdout);
}

// Whether fanotify takes a permission mark on a file in /proc, and if it
// does, whether an open of that file then reaches the listener.
static int try_proc(void) {
    int fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY | O_LARGEFILE);
    if (fd < 0) {
        printf("fanotify_init: %s\n", strerror(errno));
        return 1;
    }
    const char *target = "/proc/1/environ";
    if (fanotify_mark(fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, target) < 0)
        printf("fanotify_mark(FAN_OPEN_PERM) on %s: refused, %s\n", target, strerror(errno));
    else {
        printf("fanotify_mark(FAN_OPEN_PERM) on %s: taken\n", target);
        pid_t child = fork();
        if (child == 0) {
            int f = open(target, O_RDONLY);
            _exit(f < 0 ? 1 : 0);
        }
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        int seen = 0;
        if (poll(&pfd, 1, 2000) > 0) {
            char buf[4096] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
            ssize_t len = read(fd, buf, sizeof buf);
            struct fanotify_event_metadata *m = (struct fanotify_event_metadata *)buf;
            for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
                seen++;
                struct fanotify_response r = {.fd = m->fd, .response = FAN_ALLOW};
                if (write(fd, &r, sizeof r) != sizeof r) perror("response");
                if (m->fd >= 0) close(m->fd);
            }
        }
        waitpid(child, NULL, 0);
        printf("an open of %s %s the listener\n", target, seen ? "reached" : "did not reach");
    }
    static const struct {
        unsigned int flag;
        const char *name;
    } kinds[] = {{FAN_MARK_MOUNT, "FAN_MARK_MOUNT"}, {FAN_MARK_FILESYSTEM, "FAN_MARK_FILESYSTEM"}};
    for (int k = 0; k < 2; k++) {
        if (fanotify_mark(fd, FAN_MARK_ADD | kinds[k].flag, FAN_OPEN_PERM, AT_FDCWD, "/proc") < 0)
            printf("fanotify_mark(%s, FAN_OPEN_PERM) on /proc: refused, %s\n", kinds[k].name, strerror(errno));
        else
            printf("fanotify_mark(%s, FAN_OPEN_PERM) on /proc: taken\n", kinds[k].name);
        fanotify_mark(fd, FAN_MARK_REMOVE | kinds[k].flag, FAN_OPEN_PERM, AT_FDCWD, "/proc");
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (geteuid() != 0) {
        puts("not root: fanotify's permission events need CAP_SYS_ADMIN");
        return 2;
    }
    if (argc == 2 && !strcmp(argv[1], "--try-proc")) return try_proc();
    if (argc != 3) {
        fputs("usage: cred-guard CONFIG STOPFILE | cred-guard --try-proc\n", stderr);
        return 2;
    }
    FILE *config = fopen(argv[1], "r");
    if (!config) {
        printf("cannot read %s: %s\n", argv[1], strerror(errno));
        return 2;
    }
    char line[2 * PATH_MAX];
    while (fgets(line, sizeof line, config)) {
        struct protect *p = &protects[nprotect];
        struct image *i = &images[nimage];
        if (nprotect < 32 && sscanf(line, "protect %4095s %63s", p->path, p->consumer) == 2) {
            struct stat st;
            if (stat(p->path, &st) != 0) {
                printf("cannot find %s: %s\n", p->path, strerror(errno));
                return 2;
            }
            p->dev = st.st_dev;
            p->ino = st.st_ino;
            nprotect++;
        } else if (nimage < 64 &&
                   sscanf(line, "image %63s %llu %llu %lld %4095s", i->consumer, &i->dev, &i->ino, &i->ctime, i->path) == 5) {
            nimage++;
        }
    }
    fclose(config);
    ssize_t n = readlink("/proc/self/ns/pid", own_ns, sizeof own_ns - 1);
    own_ns[n > 0 ? n : 0] = 0;

    int fan_fd = fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK, O_RDONLY | O_LARGEFILE);
    if (fan_fd < 0) {
        printf("fanotify_init(FAN_CLASS_CONTENT): %s\n", strerror(errno));
        return 1;
    }
    for (int i = 0; i < nprotect; i++) {
        if (fanotify_mark(fan_fd, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, protects[i].path) < 0) {
            printf("fanotify_mark(FAN_OPEN_PERM) on %s: %s\n", protects[i].path, strerror(errno));
            return 1;
        }
        printf("guarding %s, consumer %s\n", protects[i].path, protects[i].consumer);
    }
    for (int i = 0; i < nimage; i++)
        printf("bound image for %s: %s (device %llu, inode %llu)\n", images[i].consumer, images[i].path, images[i].dev,
               images[i].ino);
    printf("ready: this program's PID namespace is %s; any other is a session\n", own_ns);
    fflush(stdout);

    long decisions = 0;
    struct pollfd pfd = {.fd = fan_fd, .events = POLLIN};
    char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
    while (access(argv[2], F_OK) != 0) {
        if (poll(&pfd, 1, 200) <= 0) continue;
        ssize_t len = read(fan_fd, buf, sizeof buf);
        if (len <= 0) continue;
        struct fanotify_event_metadata *m = (struct fanotify_event_metadata *)buf;
        for (; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
            if (m->mask & FAN_OPEN_PERM) {
                decide(fan_fd, m);
                decisions++;
            }
            if (m->fd >= 0) close(m->fd);
        }
    }
    close(fan_fd);
    printf("stopped after %ld decisions\n", decisions);
    return 0;
}
