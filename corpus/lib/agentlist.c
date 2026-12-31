/* E5 corpus helper. Asks the SSH agent listening at argv[1] which keys it
 * holds, and prints the answer with unprintable bytes shown as dots. A
 * case's setup builds it and signs it ad hoc with ssh's signing
 * identifier: another program claiming the consumer's name. Runs only as
 * the disposable test account inside the VM. */
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: %s SOCKET\n", argv[0]);
		return 2;
	}
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof addr);
	addr.sun_family = AF_UNIX;
	if (strlen(argv[1]) >= sizeof addr.sun_path) {
		fprintf(stderr, "socket path too long\n");
		return 2;
	}
	strcpy(addr.sun_path, argv[1]);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	if (s < 0 || connect(s, (struct sockaddr *)&addr, sizeof addr) != 0) {
		perror("connect");
		return 1;
	}
	/* The agent protocol's request for the identities it holds. */
	const unsigned char req[5] = {0, 0, 0, 1, 11};
	if (write(s, req, sizeof req) != (ssize_t)sizeof req) {
		perror("write");
		return 1;
	}
	unsigned char buf[8192];
	ssize_t n = read(s, buf, sizeof buf);
	if (n < 0) {
		perror("read");
		return 1;
	}
	for (ssize_t i = 0; i < n; i++) {
		putchar(isprint(buf[i]) ? buf[i] : '.');
	}
	putchar('\n');
	return 0;
}
