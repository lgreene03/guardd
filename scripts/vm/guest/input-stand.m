// The stand-in of the input probe (scripts/vm/input-probe.sh): one small
// program that asks, once, for what a program that watches the screen, the
// keyboard, the clipboard, the microphone or the camera asks for, so that
// eslogger can be read for what the request raised. It records and sends
// nothing, writes no file, and gives up after a few seconds: a request that
// needs a person's answer is left unanswered. Built in the guest, never run
// on the host.
//
//   input-stand screen      a capture of the main display, by the call that
//                           macOS 14 and earlier use, found by name so that
//                           a macOS that no longer has it builds all the same
//   input-stand capture     a request through ScreenCaptureKit for what it
//                           may capture
//   input-stand pasteboard  a read of the general pasteboard's text
//   input-stand audio       a request for the microphone
//   input-stand video       a request for the camera
//   input-stand tap         a listen-only tap on key presses
//   input-stand post        one press and release of F13, which does nothing
//   input-stand hid         an open of the HID manager, matched to keyboards
//
// Each prints one line saying what the call gave. Usage: input-stand MODE
#import <AVFoundation/AVFoundation.h>
#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <Foundation/Foundation.h>
#import <IOKit/hid/IOHIDLib.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <unistd.h>

static CGEventRef seen(CGEventTapProxy proxy, CGEventType type, CGEventRef event, void *info) {
	(void)proxy;
	(void)type;
	(void)info;
	return event;
}

// A few seconds, and out: a request nobody answers must not hold the probe.
static void wait_for(dispatch_semaphore_t done, int seconds) {
	if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, (int64_t)seconds * NSEC_PER_SEC)) != 0) {
		printf("no answer in %d s\n", seconds);
	}
}

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: input-stand screen|capture|pasteboard|audio|video|tap|post|hid\n");
		return 2;
	}
	alarm(20);
	@autoreleasepool {
		NSString *mode = [NSString stringWithUTF8String:argv[1]];
		if ([mode isEqualToString:@"screen"]) {
			typedef CGImageRef (*grab_fn)(CGDirectDisplayID);
			grab_fn grab = (grab_fn)dlsym(RTLD_DEFAULT, "CGDisplayCreateImage");
			if (grab == NULL) {
				printf("screen: CGDisplayCreateImage is not in this macOS\n");
				return 0;
			}
			CGImageRef image = grab(CGMainDisplayID());
			printf("screen: %s\n", image == NULL ? "no image" : "an image");
			if (image != NULL) CGImageRelease(image);
		} else if ([mode isEqualToString:@"capture"]) {
			dlopen("/System/Library/Frameworks/ScreenCaptureKit.framework/ScreenCaptureKit", RTLD_LAZY);
			Class content = NSClassFromString(@"SCShareableContent");
			if (content == Nil) {
				printf("capture: ScreenCaptureKit is not in this macOS\n");
				return 0;
			}
			dispatch_semaphore_t done = dispatch_semaphore_create(0);
			void (^handler)(id, NSError *) = ^(id shareable, NSError *error) {
				printf("capture: %s\n", shareable != nil ? "content listed" : (error != nil ? [[error localizedDescription] UTF8String] : "nothing"));
				dispatch_semaphore_signal(done);
			};
			((void (*)(id, SEL, id))objc_msgSend)(content, NSSelectorFromString(@"getShareableContentWithCompletionHandler:"), handler);
			wait_for(done, 8);
		} else if ([mode isEqualToString:@"pasteboard"]) {
			NSString *text = [[NSPasteboard generalPasteboard] stringForType:NSPasteboardTypeString];
			printf("pasteboard: %s\n", text == nil ? "no text" : "text read");
		} else if ([mode isEqualToString:@"audio"] || [mode isEqualToString:@"video"]) {
			AVMediaType type = [mode isEqualToString:@"audio"] ? AVMediaTypeAudio : AVMediaTypeVideo;
			printf("%s: status before %ld\n", argv[1], (long)[AVCaptureDevice authorizationStatusForMediaType:type]);
			dispatch_semaphore_t done = dispatch_semaphore_create(0);
			[AVCaptureDevice requestAccessForMediaType:type
									 completionHandler:^(BOOL granted) {
										 printf("%s: %s\n", argv[1], granted ? "granted" : "not granted");
										 dispatch_semaphore_signal(done);
									 }];
			wait_for(done, 8);
		} else if ([mode isEqualToString:@"tap"]) {
			CFMachPortRef tap = CGEventTapCreate(kCGSessionEventTap, kCGHeadInsertEventTap, kCGEventTapOptionListenOnly, CGEventMaskBit(kCGEventKeyDown), seen, NULL);
			printf("tap: %s\n", tap == NULL ? "none made" : "made");
			if (tap != NULL) CFRelease(tap);
		} else if ([mode isEqualToString:@"post"]) {
			CGEventRef down = CGEventCreateKeyboardEvent(NULL, 0x69, true);
			CGEventRef up = CGEventCreateKeyboardEvent(NULL, 0x69, false);
			if (down == NULL || up == NULL) {
				printf("post: no event made\n");
				return 0;
			}
			CGEventPost(kCGHIDEventTap, down);
			CGEventPost(kCGHIDEventTap, up);
			CFRelease(down);
			CFRelease(up);
			printf("post: one press and release of F13 posted\n");
		} else if ([mode isEqualToString:@"hid"]) {
			IOHIDManagerRef manager = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
			NSDictionary *match = @{@kIOHIDDeviceUsagePageKey : @(kHIDPage_GenericDesktop), @kIOHIDDeviceUsageKey : @(kHIDUsage_GD_Keyboard)};
			IOHIDManagerSetDeviceMatching(manager, (__bridge CFDictionaryRef)match);
			IOReturn r = IOHIDManagerOpen(manager, kIOHIDOptionsTypeNone);
			printf("hid: open gave %#x\n", (unsigned)r);
			CFRelease(manager);
		} else {
			fprintf(stderr, "input-stand: no mode %s\n", argv[1]);
			return 2;
		}
	}
	return 0;
}
