#include <spawn.h>
#include "../systemhook/src/common/common.h"
#include "boomerang.h"
#include "crashreporter.h"
#include "update.h"
#include <libjailbreak/util.h>
#include <substrate.h>
#include <mach-o/dyld.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <litehook.h>
#include "jbserver/jbserver_local.h"
#include "hookd_provider.h"
extern char **environ;

void abort_with_reason(uint32_t reason_namespace, uint64_t reason_code, const char *reason_string, uint64_t reason_flags);

extern int systemwide_trust_file_by_path(const char *path);
extern int platform_set_process_debugged(uint64_t pid, bool fullyDebugged);
extern void systemwide_domain_set_enabled(bool enabled);

#define LOG_PROCESS_LAUNCHES 1

extern bool gInEarlyBoot;
extern bool gFreeBootLogoBeforeBackboardd;
void free_boot_logo(void);

void early_boot_done(void)
{
	gInEarlyBoot = false;
}

void ensure_fakelib_mounted(void)
{
	struct statfs fsb;
	if (statfs("/usr/lib", &fsb) != 0) return;
	if (strcmp(fsb.f_mntonname, "/usr/lib") != 0) {
		systemwide_domain_set_enabled(true);

		// The jailbreak server is not reachable at this point in the launchd lifecycle
		// So we need to host our own, just so that jbctl can talk to it
		mach_port_t serverPort = jbserver_local_start();
		jbctl_earlyboot(serverPort, "internal", "fakelib", "mount", NULL);
		jbserver_local_stop();

		// Note down that the jailbreak was hidden
		// So that after the userspace reboot, we can unmount fakelib again
		setenv("DOPAMINE_IS_HIDDEN", "1", true);
	}
}

int __posix_spawn_orig_wrapper(pid_t *restrict pid, const char *restrict path,
					   struct _posix_spawn_args_desc *desc,
					   char *const argv[restrict],
					   char *const envp[restrict])
{
	// we need to disable the crash reporter during the orig call
	// otherwise the child process inherits the exception ports
	// and this would trip jailbreak detections
	crashreporter_pause();	
	int r = __posix_spawn_inline(pid, path, desc, argv, envp);
	crashreporter_resume();

	return r;
}

int __posix_spawn_hook(pid_t *restrict pid, const char *restrict path,
					   struct _posix_spawn_args_desc *desc,
					   char *const argv[restrict],
					   char *const envp[restrict])
{
	if (path) {
		char executablePath[1024];
		uint32_t bufsize = sizeof(executablePath);
		_NSGetExecutablePath(&executablePath[0], &bufsize);
		if (!strcmp(path, executablePath)) {
			// This spawn will perform a userspace reboot...
			// Instead of the ordinary hook, we want to reinsert this dylib
			// This has already been done in envp so we only need to call the original posix_spawn

			// We are back in "early boot" for the remainder of this launchd instance
			// Mainly so we don't lock up while spawning boomerang
			gInEarlyBoot = true;

			hookd_provider_teardown();

			// If the jailbreak is currently hidden, fakelib is not mounted
			// It needs to be mounted to regain launchd code execution after the userspace reboot
			ensure_fakelib_mounted();

#if LOG_PROCESS_LAUNCHES
			FILE *f = fopen("/var/mobile/launch_log.txt", "a");
			fprintf(f, "==== USERSPACE REBOOT ====\n");
			fclose(f);
#endif

			// Before the userspace reboot, we want to stash the primitives into boomerang
			boomerang_stashPrimitives();

			// Fix Xcode debugging being broken after the userspace reboot
			if (__builtin_available(iOS 17.0, *)) {
				unmount("/System/Developer", MNT_FORCE);
			}
			else {
				unmount("/Developer", MNT_FORCE);
			}

			// If there is a pending jailbreak update, apply it now
			const char *stagedJailbreakUpdate = getenv("STAGED_JAILBREAK_UPDATE");
			if (stagedJailbreakUpdate) {
				int r = jbupdate_basebin(stagedJailbreakUpdate);
				if (r != 0) {
					char msg[1000];
					snprintf(msg, 1000, "Failed updating basebin (error %d).", r);
					abort_with_reason(7, 1, msg, 0);
				}
				unsetenv("STAGED_JAILBREAK_UPDATE");
			}

			// Always use environ instead of envp, as boomerang_stashPrimitives calls setenv
			// setenv / unsetenv can sometimes cause environ to get reallocated
			// In that case envp may point to garbage or be empty
			// Say goodbye to this process
			return __posix_spawn_orig_wrapper(pid, path, desc, argv, environ);
		}
	}

#if LOG_PROCESS_LAUNCHES
	if (path) {
		FILE *f = fopen("/var/mobile/launch_log.txt", "a");
		fprintf(f, "%s", path);
		int ai = 0;
		while (argv) {
			if (argv[ai]) {
				if (ai >= 1) {
					fprintf(f, " %s", argv[ai]);
				}
				ai++;
			}
			else {
				break;
			}
		}
		fprintf(f, "\n");
		fclose(f);

		// if (!strcmp(path, "/usr/libexec/xpcproxy")) {
		// 	const char *tmpBlacklist[] = {
		// 		"com.apple.logd"
		// 	};
		// 	size_t blacklistCount = sizeof(tmpBlacklist) / sizeof(tmpBlacklist[0]);
		// 	for (size_t i = 0; i < blacklistCount; i++)
		// 	{
		// 		if (!strcmp(tmpBlacklist[i], firstArg)) {
		// 			FILE *f = fopen("/var/mobile/launch_log.txt", "a");
		// 			fprintf(f, "blocked injection %s\n", firstArg);
		// 			fclose(f);
		// 			return __posix_spawn_orig_wrapper(pid, path, file_actions, desc, envp);
		// 		}
		// 	}
		// }
	}
#endif

	// We can't support injection into processes that get spawned before the launchd XPC server is up
	// (Technically we could but there is little reason to, since it requires additional work)
	if (gInEarlyBoot) {
		if (!strcmp(path, "/usr/libexec/xpcproxy")) {
			// The spawned process being xpcproxy indicates that the launchd XPC server is up
			// All processes spawned including this one should be injected into
			early_boot_done();
		}
		else {
			return __posix_spawn_orig_wrapper(pid, path, desc, argv, envp);
		}
	}

	// If we're drawing a boot logo, free up it's resources before backboardd starts
	if (gFreeBootLogoBeforeBackboardd) {
		if (!strcmp(path, "/usr/libexec/xpcproxy")) {
			if (argv[0]) {
				if (argv[1]) {
					if (!strcmp(argv[1], "com.apple.backboardd")) {
						free_boot_logo();
						gFreeBootLogoBeforeBackboardd = false;
					}
				}
			}
		}
	}

	return posix_spawn_hook_shared(pid, path, desc, argv, envp, __posix_spawn_orig_wrapper, systemwide_trust_file_by_path, platform_set_process_debugged, jbsetting(jetsamMultiplier));
}

extern void dbg_log(const char *fmt, ...);

// High-level posix_spawn hook via GOT rebinding — catches launchd's actual calls
static int (*orig_posix_spawn)(pid_t *restrict, const char *restrict,
	const posix_spawn_file_actions_t *, const posix_spawnattr_t *,
	char *const[restrict], char *const[restrict]) = NULL;

static int posix_spawn_hook_high(pid_t *restrict pid, const char *restrict path,
	const posix_spawn_file_actions_t *file_actions, const posix_spawnattr_t *attrp,
	char *const argv[restrict], char *const envp[restrict])
{
	if (!path) return orig_posix_spawn(pid, path, file_actions, attrp, argv, envp);

#if LOG_PROCESS_LAUNCHES
	{
		FILE *f = fopen("/var/mobile/launch_log.txt", "a");
		if (f) { fprintf(f, "[ps_high] %s\n", path); fclose(f); }
	}
#endif

	if (gInEarlyBoot) {
		if (!strcmp(path, "/usr/libexec/xpcproxy")) {
			early_boot_done();
		} else {
			crashreporter_pause();
			int r = orig_posix_spawn(pid, path, file_actions, attrp, argv, envp);
			crashreporter_resume();
			return r;
		}
	}

	// Check SafeMode — don't inject into safe mode processes
	if (envp) {
		for (int i = 0; envp[i]; i++) {
			if (!strncmp(envp[i], "_SafeMode=1", 11)) {
				return orig_posix_spawn(pid, path, file_actions, attrp, argv, envp);
			}
		}
	}

	// Check if DYLD_INSERT_LIBRARIES already has systemhook
	bool hasInsert = false;
	if (envp) {
		for (int i = 0; envp[i]; i++) {
			if (!strncmp(envp[i], "DYLD_INSERT_LIBRARIES=", 22) &&
			    strstr(envp[i], "/systemhook.dylib")) {
				hasInsert = true;
				break;
			}
		}
	}

	// Trust the binary
	systemwide_trust_file_by_path(path);

	if (!hasInsert && access("/usr/lib/systemhook.dylib", F_OK) == 0) {
		int envc = 0;
		if (envp) while (envp[envc]) envc++;

		char **new_envp = alloca((envc + 2) * sizeof(char *));
		new_envp[0] = "DYLD_INSERT_LIBRARIES=/usr/lib/systemhook.dylib";
		for (int i = 0; i < envc; i++) new_envp[i + 1] = (char *)envp[i];
		new_envp[envc + 1] = NULL;

		crashreporter_pause();
		int r = orig_posix_spawn(pid, path, file_actions, attrp, argv, (char *const *)new_envp);
		crashreporter_resume();

		if (r == 0 && pid) {
			platform_set_process_debugged(*pid, true);
		}
		return r;
	}

	crashreporter_pause();
	int r = orig_posix_spawn(pid, path, file_actions, attrp, argv, envp);
	crashreporter_resume();
	return r;
}

void initSpawnHooks(void)
{
	// Try the original __posix_spawn code-patch approach (may work on non-SPTM)
	dbg_log("initSpawnHooks: hooking __posix_spawn %p -> %p", __posix_spawn, __posix_spawn_hook);
	kern_return_t kr = litehook_hook_function(__posix_spawn, __posix_spawn_hook);
	dbg_log("initSpawnHooks: litehook_hook_function returned %d", kr);

	// ALSO hook posix_spawn via GOT rebinding — this is the RELIABLE path
	// launchd calls posix_spawn() through the GOT, so this always works
	orig_posix_spawn = posix_spawn;
	litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, posix_spawn, posix_spawn_hook_high, NULL);
	dbg_log("initSpawnHooks: posix_spawn GOT rebind applied (orig=%p)", orig_posix_spawn);
}