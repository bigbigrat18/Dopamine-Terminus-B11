#import <Foundation/Foundation.h>
#import <libjailbreak/libjailbreak.h>
#import <libjailbreak/util.h>
#import <libjailbreak/kernel.h>
#import <libjailbreak/display.h>
#import <mach-o/dyld.h>
#import <os/alloc_once_private.h>
#import <dlfcn.h>
#import <spawn.h>
#import <pthread.h>
#import <sys/sysctl.h>
#import <substrate.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <kern_memorystatus.h>
#include <stdarg.h>

#import "hookd_provider.h"
#import <libjailbreak/hookd.h>
#import <litehook.h>
#import "../systemhook/src/common/common.h"
#import "../systemhook/src/common/hookd_external.h"
#import "spawn_hook.h"
#import "xpc_hook.h"
#import "daemon_hook.h"
#import "ipc_hook.h"
#import "jetsam_hook.h"
#import "crashreporter.h"
#import "boomerang.h"
#import "update.h"
#import "jbserver/jbserver_local.h"
#import "asl.h"

bool gInEarlyBoot = true;

static FILE *gDebugLog = NULL;
void dbg_log(const char *fmt, ...) {
	if (!gDebugLog) {
		gDebugLog = fopen("/var/tmp/launchhook_debug.log", "a");
	}
	if (gDebugLog) {
		va_list ap;
		va_start(ap, fmt);
		vfprintf(gDebugLog, fmt, ap);
		va_end(ap);
		fputc('\n', gDebugLog);
		fflush(gDebugLog);
	}
}

void abort_with_reason(uint32_t reason_namespace, uint64_t reason_code, const char *reason_string, uint64_t reason_flags);
extern void systemwide_domain_set_enabled(bool enabled);

// Boot logo drawing invokes some IOKit stuff that seems to initialize os_log / asl
// We need to temporarily set asl_enabled to false so that it will skip that initialization
// If we don't do this and it does the initialization, we will cause an assert in _os_log_simple_reinit_4launchd later
void exec_with_asl_disabled(void (^block)(void))
{
	struct asl_context *aslCtx = os_alloc_once(OS_ALLOC_ONCE_KEY_LIBSYSTEM_PLATFORM_ASL, sizeof(struct asl_context), NULL);
	aslCtx->asl_enabled = false;
	block();
	aslCtx->asl_enabled = true;
}

struct drawctx *gBootLogoDrawCtx = NULL;
bool gFreeBootLogoBeforeBackboardd = NO;

void draw_boot_logo(const char *bootLogoPath)
{
	exec_with_asl_disabled(^{
		if (!gBootLogoDrawCtx) {
			gBootLogoDrawCtx = drawctx_init();
		}

		if (bootLogoPath) {
			if (!access(bootLogoPath, R_OK)) {
				// When launchd tears down the userspace, it will do so in no particular order
				// If SpringBoard gets unloaded before backboardd, backboardd will draw a spinning wheel to the framebuffer
				// If this happens after we wrote the boot logo to the framebuffer, it will be replaced by that
				// Therefore, we kill backboardd early so that this race does not happen
				killall("/usr/libexec/backboardd", SIGTERM);
				drawctx_draw_image_path(gBootLogoDrawCtx, bootLogoPath);
			}
		}
	});
}

void free_boot_logo(void)
{
	drawctx_free(gBootLogoDrawCtx);
	gBootLogoDrawCtx = NULL;
}

int (*sysctlbyname_orig)(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) = NULL;
int sysctlbyname_hook(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
{
	int r = sysctlbyname_orig(name, oldp, oldlenp, newp, newlen);
	if (!strcmp(name, "kern.willuserspacereboot")) {
		draw_boot_logo(JBROOT_PATH("/basebin/bootlogo.jp2"));
	}
	return r;
}

__attribute__((constructor)) static void initializer(void)
{
	dbg_log("=== launchhook constructor start (pid=%d) ===", getpid());
	crashreporter_start();

	@autoreleasepool {
		Dl_info selfInfo;
		if (dladdr(&initializer, &selfInfo) != 0) {
			NSString *selfPath = [NSString stringWithUTF8String:selfInfo.dli_fname];
			gSystemInfo.jailbreakInfo.rootPath = strdup(selfPath.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent.fileSystemRepresentation);
		}
	}
	dbg_log("jbroot: %s", gSystemInfo.jailbreakInfo.rootPath ?: "(null)");

	const char *jbupdatePrevVersion = getenv("JBUPDATE_PREV_VERSION");
	const char *jbupdateNewVersion = getenv("JBUPDATE_NEW_VERSION");
	if (jbupdatePrevVersion && jbupdateNewVersion) {
		jbupdate_finalize_stage1(jbupdatePrevVersion, jbupdateNewVersion);
	}

	bool firstLoad = false;
	bool isReboot = (getenv("DOPAMINE_INITIALIZED") != 0);

	// On iOS 27+, the dyldhook may have replaced DOPAMINE_INITIALIZED with
	// DYLD_INSERT_LIBRARIES to get us loaded. Detect reboot via boomerang port.
	if (!isReboot) {
		mach_port_t *checkPorts;
		mach_msg_type_number_t checkPortsCount = 0;
		if (mach_ports_lookup(mach_task_self(), &checkPorts, &checkPortsCount) == 0 && checkPortsCount >= 3) {
			if (checkPorts[2] != MACH_PORT_NULL) {
				dbg_log("DOPAMINE_INITIALIZED missing but boomerang port found — reboot via dyldhook env injection");
				isReboot = true;
			}
			vm_deallocate(mach_task_self(), (vm_address_t)checkPorts, checkPortsCount * sizeof(mach_port_t));
		}
	}

	if (isReboot) {
		dbg_log("userspace reboot path");
		if (!access("/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRRootCommander.volatile.plist", W_OK)) {
			remove("/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRRootCommander.volatile.plist");
		}
		if (!access("/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRLaunchNotificationController.volatile.plist", W_OK)) {
			remove("/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRLaunchNotificationController.volatile.plist");
		}

		draw_boot_logo(JBROOT_PATH("/basebin/bootlogo.jp2"));
		gFreeBootLogoBeforeBackboardd = YES;
	}
	else {
		dbg_log("first load — live injection path");
		gInEarlyBoot = false;
		firstLoad = true;
	}

	dbg_log("boomerang_recoverPrimitives(firstLoad=%d) ...", firstLoad);
	int err = boomerang_recoverPrimitives(firstLoad, true);
	dbg_log("boomerang_recoverPrimitives returned %d", err);
	if (err != 0) {
		char msg[1000];
		snprintf(msg, 1000, "Dopamine: Failed to recover primitives (error %d), cannot continue.", err);
		dbg_log("FATAL: %s", msg);
		abort_with_reason(7, 1, msg, 0);
		return;
	}

	if (jbupdatePrevVersion && jbupdateNewVersion) {
		jbupdate_finalize_stage2(jbupdatePrevVersion, jbupdateNewVersion);
		unsetenv("JBUPDATE_PREV_VERSION");
		unsetenv("JBUPDATE_NEW_VERSION");
	}

	dbg_log("cs_allow_invalid ...");
	cs_allow_invalid(proc_self(), false);
	dbg_log("cs_allow_invalid done");

	if (__builtin_available(iOS 19.0, *)) {
		dbg_log("iOS 26+ path: init hookd provider ...");
		hookd_provider_init();
		litehook_hook_memory = litehook_hook_memory_hookd;
		litehook_hook_function(mach_vm_protect, mach_vm_protect_fixed);
		init_hookd_external_support();
		dbg_log("hookd provider init done");
	}

	dbg_log("initXPCHooks ...");
	initXPCHooks();
	dbg_log("initDaemonHooks ...");
	initDaemonHooks();
	dbg_log("initSpawnHooks ...");
	initSpawnHooks();
	dbg_log("initIPCHooks ...");
	initIPCHooks();
	dbg_log("initJetsamHook ...");
	initJetsamHook();

	sysctlbyname_orig = sysctlbyname;
	litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)sysctlbyname, (void *)sysctlbyname_hook, NULL);

	if (getenv("DOPAMINE_IS_HIDDEN") != 0) {
		mach_port_t serverPort = jbserver_local_start();
		jbctl_earlyboot(serverPort, "internal", "fakelib", "unmount", NULL);
		jbserver_local_stop();
		systemwide_domain_set_enabled(false);
		unsetenv("DOPAMINE_IS_HIDDEN");
	}

	setenv("DYLD_INSERT_LIBRARIES", JBROOT_PATH("/basebin/launchdhook.dylib"), 1);
	setenv("DOPAMINE_INITIALIZED", "1", 1);
	setenv("LAUNCHD_UUID", [NSUUID UUID].UUIDString.UTF8String, 1);
	dbg_log("=== launchhook constructor DONE ===");
}