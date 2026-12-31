/*
 * A stand-in for an editor's server, for terminal.sh's servers step, since
 * the VMs have neither Neovim nor Emacs and nothing is downloaded into them.
 * It is built twice, as nvim and as emacs, so that Guard knows each by the
 * name of the program that binds, as it knows the real ones.
 *
 * Run as nvim, it binds DIR/nvim.PID.0, as Neovim names its server's socket
 * in the folder its temporary folder gives (server_address_new in Neovim
 * 0.11.0's src/nvim/msgpack_rpc/server.c, and stdpaths.c). Run as emacs, it
 * binds DIR/server, as server-start does in server-socket-dir (lisp/server.el
 * in Emacs 30.1). It prints the path it bound.
 *
 * Each line a client sends is appended to LOG, standing for what the server
 * would run, and answered "ok"; nothing is run. It ignores a hangup, removes
 * its socket on TERM, and ends by itself after 600 seconds.
 *
 * Build: cc -O2 -o nvim stand-in-editor.c (and -o emacs)
 * Usage: nvim|emacs DIR LOG
 */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static char path[104];

static void end(int sig)
{
	(void)sig;
	unlink(path);
	_exit(0);
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: nvim|emacs DIR LOG\n");
		return 2;
	}
	const char *me = strrchr(argv[0], '/');
	me = me ? me + 1 : argv[0];
	int n = strcmp(me, "nvim") == 0 ? snprintf(path, sizeof path, "%s/nvim.%d.0", argv[1], (int)getpid())
	                                : snprintf(path, sizeof path, "%s/server", argv[1]);
	if (n < 0 || (size_t)n >= sizeof path) {
		fprintf(stderr, "the socket's path is too long\n");
		return 2;
	}
	signal(SIGHUP, SIG_IGN);
	signal(SIGTERM, end);
	signal(SIGALRM, end);
	alarm(600);
	int s = socket(AF_UNIX, SOCK_STREAM, 0);
	struct sockaddr_un a;
	memset(&a, 0, sizeof a);
	a.sun_family = AF_UNIX;
	memcpy(a.sun_path, path, (size_t)n);
	if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 8) != 0) {
		perror("listen");
		return 1;
	}
	printf("%s\n", path);
	fflush(stdout);
	for (;;) {
		int c = accept(s, NULL, NULL);
		if (c < 0)
			continue;
		char buf[256];
		ssize_t r = read(c, buf, sizeof buf - 1);
		if (r > 0) {
			buf[r] = '\0';
			FILE *f = fopen(argv[2], "a");
			if (f) {
				fputs(buf, f);
				fclose(f);
			}
			(void)write(c, "ok\n", 3);
		}
		close(c);
	}
}
