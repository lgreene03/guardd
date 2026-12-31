/* E6: clones one file to a new name with clonefile(2), which does not open
 * the source for reading, unlike `cp -c`, which opens it first. */
#include <stdio.h>
#include <sys/clonefile.h>

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s SOURCE DESTINATION\n", argv[0]);
		return 2;
	}
	if (clonefile(argv[1], argv[2], 0) != 0) {
		perror("clonefile");
		return 1;
	}
	return 0;
}
