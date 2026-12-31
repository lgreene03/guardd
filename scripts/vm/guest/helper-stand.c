/*
 * A stand-in for the helper an application has launchd run as root, and for a
 * program that connects to it, for the input check (guest/input.sh). The
 * helper answers each message with the user it runs as and does nothing else;
 * it ends by itself after ten minutes.
 *
 * Usage: helper-stand serve SERVICE   (what launchd runs)
 *        helper-stand ask SERVICE     (one message: exit 0 if root answered)
 */
#include <dispatch/dispatch.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

static int serve(const char *service) {
	alarm(600);
	xpc_connection_t listener = xpc_connection_create_mach_service(service, NULL, XPC_CONNECTION_MACH_SERVICE_LISTENER);
	xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
		if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) {
			return;
		}
		xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
			xpc_object_t reply = xpc_get_type(msg) == XPC_TYPE_DICTIONARY ? xpc_dictionary_create_reply(msg) : NULL;
			if (reply) {
				xpc_dictionary_set_int64(reply, "uid", (int64_t)geteuid());
				xpc_connection_send_message(peer, reply);
			}
		});
		xpc_connection_resume(peer);
	});
	xpc_connection_resume(listener);
	dispatch_main();
}

static int ask(const char *service) {
	alarm(10);
	xpc_connection_t helper = xpc_connection_create_mach_service(service, NULL, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
	xpc_connection_set_event_handler(helper, ^(xpc_object_t event) {
		(void)event;
	});
	xpc_connection_resume(helper);
	xpc_object_t answer = xpc_connection_send_message_with_reply_sync(helper, xpc_dictionary_create(NULL, NULL, 0));
	if (xpc_get_type(answer) != XPC_TYPE_DICTIONARY || !xpc_dictionary_get_value(answer, "uid")) {
		puts("the helper did not answer");
		return 1;
	}
	long long uid = xpc_dictionary_get_int64(answer, "uid");
	printf("the helper answered as user %lld\n", uid);
	return uid == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
	if (argc == 3 && strcmp(argv[1], "serve") == 0) {
		return serve(argv[2]);
	}
	if (argc == 3 && strcmp(argv[1], "ask") == 0) {
		return ask(argv[2]);
	}
	fputs("usage: helper-stand serve|ask SERVICE\n", stderr);
	return 2;
}
