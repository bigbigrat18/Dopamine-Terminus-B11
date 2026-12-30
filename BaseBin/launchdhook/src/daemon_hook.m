#import <xpc/xpc.h>
#import <xpc_private.h>
#import <sys/types.h>
#import <sys/stat.h>
#import <unistd.h>
#import <substrate.h>
#import <mach-o/dyld.h>
#import <libjailbreak/libjailbreak.h>
#import <Foundation/Foundation.h>
#import <litehook.h>

void xpc_dictionary_add_launch_daemon_plist_at_path(xpc_object_t xdict, const char *path)
{
	int ldFd = open(path, O_RDONLY);
	if (ldFd >= 0) {
		struct stat s = {};
		if(fstat(ldFd, &s) != 0) {
			close(ldFd);
			return;
		}
		size_t len = s.st_size;
		void *addr = mmap(NULL, len, PROT_READ, MAP_FILE | MAP_PRIVATE, ldFd, 0);
		if (addr != MAP_FAILED) {
			xpc_object_t daemonXdict = xpc_create_from_plist(addr, len);
			if (daemonXdict) {
				xpc_dictionary_set_value(xdict, path, daemonXdict);
			}
			munmap(addr, len);
		}
		close(ldFd);
	}
}

extern void dbg_log(const char *fmt, ...);

xpc_object_t (*xpc_dictionary_get_value_orig)(xpc_object_t xdict, const char *key);
xpc_object_t xpc_dictionary_get_value_hook(xpc_object_t xdict, const char *key)
{
	xpc_object_t origXvalue = xpc_dictionary_get_value_orig(xdict, key);
	if (!strcmp(key, "LaunchDaemons")) {
		dbg_log("[daemon_hook] LaunchDaemons key intercepted! origXvalue type=%s",
			origXvalue ? xpc_type_get_name(xpc_get_type(origXvalue)) : "(null)");
		if (xpc_get_type(origXvalue) == XPC_TYPE_DICTIONARY) {
			NSError *bbErr = nil;
			NSArray *bbDaemons = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:JBROOT_PATH(@"/basebin/LaunchDaemons") error:&bbErr];
			dbg_log("[daemon_hook] basebin LaunchDaemons: %s (err: %s)",
				bbDaemons.description.UTF8String ?: "(null)", bbErr.description.UTF8String ?: "none");
			for (NSString *daemonPlistName in bbDaemons) {
				if ([daemonPlistName.pathExtension isEqualToString:@"plist"]) {
					NSString *fullPath = [JBROOT_PATH(@"/basebin/LaunchDaemons") stringByAppendingPathComponent:daemonPlistName];
					dbg_log("[daemon_hook] adding basebin daemon: %s", fullPath.fileSystemRepresentation);
					xpc_dictionary_add_launch_daemon_plist_at_path(origXvalue, fullPath.fileSystemRepresentation);
				}
			}
			NSError *libErr = nil;
			NSArray *libDaemons = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:JBROOT_PATH(@"/Library/LaunchDaemons") error:&libErr];
			dbg_log("[daemon_hook] Library LaunchDaemons: %s (err: %s)",
				libDaemons.description.UTF8String ?: "(null)", libErr.description.UTF8String ?: "none");
			for (NSString *daemonPlistName in libDaemons) {
				if ([daemonPlistName.pathExtension isEqualToString:@"plist"]) {
					NSString *fullPath = [JBROOT_PATH(@"/Library/LaunchDaemons") stringByAppendingPathComponent:daemonPlistName];
					dbg_log("[daemon_hook] adding library daemon: %s", fullPath.fileSystemRepresentation);
					xpc_dictionary_add_launch_daemon_plist_at_path(origXvalue, fullPath.fileSystemRepresentation);
				}
			}
			xpc_dictionary_set_value(origXvalue, "/System/Library/LaunchDaemons/com.apple.mtmergeprops.plist", NULL);
		}
	}
	else if (!strcmp(key, "Paths")) {
		if (xpc_get_type(origXvalue) == XPC_TYPE_ARRAY) {
			xpc_array_set_string(origXvalue, XPC_ARRAY_APPEND, JBROOT_PATH("/basebin/LaunchDaemons"));
			xpc_array_set_string(origXvalue, XPC_ARRAY_APPEND, JBROOT_PATH("/Library/LaunchDaemons"));
		}
	}
	else if (!strcmp(key, "com.apple.private.xpc.launchd.userspace-reboot")) {
		if (!origXvalue || xpc_get_type(origXvalue) == XPC_TYPE_BOOL) {
			bool origValue = false;
			if (origXvalue) {
				origValue = xpc_bool_get_value(origXvalue);
			}
			if (!origValue) {
				// Allow watchdogd to do userspace reboots
				return xpc_dictionary_get_value_orig(xdict, "com.apple.private.iowatchdog.user-access");
			}
		}
	}
	return origXvalue;
}

void initDaemonHooks(void)
{
	xpc_dictionary_get_value_orig = xpc_dictionary_get_value;
	litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, xpc_dictionary_get_value, (void *)xpc_dictionary_get_value_hook, NULL);
}