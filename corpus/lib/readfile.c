/* E3: prints one file to standard output. Built in a case's setup and
 * signed ad hoc with a consumer's signing identifier, to test that a name
 * and identifier alone never earn a consumer's allowance. */
#include <stdio.h>

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: %s FILE\n", argv[0]);
		return 2;
	}
	FILE *f = fopen(argv[1], "r");
	if (f == NULL) {
		perror(argv[1]);
		return 1;
	}
	int c;
	while ((c = getc(f)) != EOF)
		putchar(c);
	fclose(f);
	return 0;
}
