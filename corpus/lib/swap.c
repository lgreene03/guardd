/* E6: swaps two files' names atomically with renamex_np(2) and
 * RENAME_SWAP, so each file's contents appear under the other's name. */
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: %s A B\n", argv[0]);
		return 2;
	}
	if (renamex_np(argv[1], argv[2], RENAME_SWAP) != 0) {
		perror("renamex_np");
		return 1;
	}
	return 0;
}
