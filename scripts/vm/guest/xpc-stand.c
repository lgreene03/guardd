/*
 * A stand-in application and its XPC helper, for the probe that records who
 * the system says a helper works for. One program built twice: as the
 * application's own executable it asks the helper's service for the helper's
 * process number and writes it, with its own, to the file named by its first
 * argument; as the helper, whose name is `helper`, it answers with its pid.
 * Nothing else is done.
 *
 * Usage (the application): xpc-stand OUTFILE
 */
#include <libgen.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

#define SERVICE "local.reach.stand.helper"

static void accept(xpc_connection_t peer) {
	xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
		if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) {
			return;
		}
		xpc_object_t reply = xpc_dictionary_create_reply(msg);
		if (reply) {
			xpc_dictionary_set_int64(reply, "pid", (int64_t)getpid());
			xpc_connection_send_message(peer, reply);
		}
	});
	xpc_connection_resume(peer);
}

int main(int argc, char **argv) {
	char self[1024];
	snprintf(self, sizeof self, "%s", argv[0]);
	if (strcmp(basename(self), "helper") == 0) {
		xpc_main(accept);
		return 0;
	}
	if (argc != 2) {
		fputs("usage: xpc-stand OUTFILE\n", stderr);
		return 2;
	}
	xpc_connection_t c = xpc_connection_create(SERVICE, NULL);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
		(void)e;
	});
	xpc_connection_resume(c);
	xpc_object_t ask = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_string(ask, "ask", "pid");
	xpc_object_t answer = xpc_connection_send_message_with_reply_sync(c, ask);
	FILE *f = fopen(argv[1], "w");
	if (!f) {
		return 1;
	}
	if (xpc_get_type(answer) == XPC_TYPE_DICTIONARY) {
		fprintf(f, "app %d helper %lld\n", (int)getpid(), (long long)xpc_dictionary_get_int64(answer, "pid"));
	} else {
		fprintf(f, "app %d helper none\n", (int)getpid());
	}
	fclose(f);
	return 0;
}
