/*
 * A stand-in for any program that asks the preferences daemon itself to
 * write a plist at a path, with no `defaults` run for Guard to judge at its
 * exec: the preferences API, given the domain as a
 * path, has cfprefsd write `<path>.plist`. Built in the guest by
 * scripts/vm/guest/mutes.sh, and run only there, against Guard's own job
 * plist, with a key nothing reads.
 *
 * Usage: prefs-write DOMAIN-PATH KEY
 * Sets KEY to true in DOMAIN-PATH's plist; exits 0 if the daemon took it.
 */
#include <CoreFoundation/CoreFoundation.h>

int main(int argc, char **argv) {
	if (argc != 3)
		return 2;
	CFStringRef app = CFStringCreateWithCString(NULL, argv[1], kCFStringEncodingUTF8);
	CFStringRef key = CFStringCreateWithCString(NULL, argv[2], kCFStringEncodingUTF8);
	if (app == NULL || key == NULL)
		return 2;
	CFPreferencesSetAppValue(key, kCFBooleanTrue, app);
	return CFPreferencesAppSynchronize(app) ? 0 : 1;
}
