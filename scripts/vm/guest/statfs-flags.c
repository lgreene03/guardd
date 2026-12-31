// What the kernel says of each mounted file system, for the volume probe
// (scripts/vm/volume-probe.sh): its mount point, type and source, its flags
// as `getfsstat(2)` gives them, and whether those hold MNT_REMOVABLE and
// MNT_LOCAL (`sys/mount.h`). It reads and prints; it mounts, unmounts and
// changes nothing.
//
// Build: cc -Wall -Wextra -Werror -o statfs-flags statfs-flags.c
// Usage: statfs-flags [MOUNT_POINT]   (one mount, or every mount)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/ucred.h>

int main(int argc, char **argv) {
	if (argc > 2) {
		fprintf(stderr, "usage: statfs-flags [MOUNT_POINT]\n");
		return 2;
	}
	int n = getfsstat(NULL, 0, MNT_NOWAIT);
	if (n < 0) {
		perror("getfsstat");
		return 1;
	}
	struct statfs *fs = calloc((size_t)n + 8, sizeof *fs);
	if (fs == NULL) {
		perror("calloc");
		return 1;
	}
	n = getfsstat(fs, (int)(((size_t)n + 8) * sizeof *fs), MNT_NOWAIT);
	if (n < 0) {
		perror("getfsstat");
		return 1;
	}
	int found = 0;
	for (int i = 0; i < n; i++) {
		if (argc == 2 && strcmp(fs[i].f_mntonname, argv[1]) != 0) continue;
		found++;
		printf("mount: %s type %s from %s flags=0x%08x removable=%s local=%s\n", fs[i].f_mntonname, fs[i].f_fstypename, fs[i].f_mntfromname, fs[i].f_flags,
			   (fs[i].f_flags & MNT_REMOVABLE) ? "yes" : "no", (fs[i].f_flags & MNT_LOCAL) ? "yes" : "no");
	}
	if (found == 0) {
		printf("mount: none found%s%s\n", argc == 2 ? " at " : "", argc == 2 ? argv[1] : "");
	}
	free(fs);
	return 0;
}
