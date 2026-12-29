//
//  main.m
//  Dopamine
//
//  Created by Lars Fröder on 23.09.23.
//

#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <mach-o/loader.h>
#import "DOAppDelegate.h"

#import "DOEnvironmentManager.h"
#import "DOJailbreaker.h"
#import <libjailbreak/info.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/util.h>
#import <libjailbreak/jbroot.h>

typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
} DOKRWSelfTestInfo;

@interface DOJailbreaker (DOTerminusSelfTest)
- (NSError *)gatherSystemInformation;
- (NSError *)doExploitation;
- (NSError *)buildPhysRWPrimitive;
- (NSError *)elevatePrivileges;
- (NSError *)cleanUpExploits;
- (NSError *)showNonDefaultSystemApps;
- (NSError *)ensureDevModeEnabled;
- (NSError *)loadBasebinTrustcache;
- (NSError *)injectLaunchdHook;
- (NSError *)applyProtection;
- (NSError *)createFakeLib;
- (NSError *)ensureNoDuplicateApps;
- (NSError *)finalizeBootstrapIfNeeded;
- (NSError *)cleanUpPostExploitation;
- (void)finalize;
@end

int DORunTerminusJBSelfTest(void) {
    int result = 1;
    @autoreleasepool {
        printf("[jbselftest] supported=%d\n",
               [[DOEnvironmentManager sharedManager] isSupported]);
        fflush(stdout);
        DOJailbreaker *jb = [DOJailbreaker new];
        NSError *err = [jb gatherSystemInformation];
        printf("[jbselftest] gather=%s\n", err.localizedDescription.UTF8String ?: "ok");
        fflush(stdout);
        if (err) return result;
        err = [jb doExploitation];
        printf("[jbselftest] exploit=%s\n", err.localizedDescription.UTF8String ?: "ok");
        fflush(stdout);
        if (err) { [jb cleanUpExploits]; return result; }
        err = [jb buildPhysRWPrimitive];
        printf("[jbselftest] physrw=%s\n", err.localizedDescription.UTF8String ?: "ok");
        fflush(stdout);
        if (err) { [jb cleanUpExploits]; return result; }
        err = [jb cleanUpExploits];
        printf("[jbselftest] cleanup=%s\n", err.localizedDescription.UTF8String ?: "ok");
        fflush(stdout);
        if (err) return result;
        err = [jb elevatePrivileges];
        printf("[jbselftest] elevate=%s uid=%d gid=%d\n",
               err.localizedDescription.UTF8String ?: "ok", getuid(), getgid());
        fflush(stdout);
        if (err) return result;
        NSError *fsErr = nil;
        [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var" error:&fsErr];
        printf("[jbselftest] /var access=%s\n",
               fsErr.localizedDescription.UTF8String ?: "ok");
        fflush(stdout);
        if (fsErr) return result;

        DOEnvironmentManager *env = [DOEnvironmentManager sharedManager];
        NSError *stepErr = nil;
#define JB_SELFTEST_STEP(label, expr) do { \
            stepErr = (expr); \
            printf("[jbselftest] %s=%s\n", label, stepErr.localizedDescription.UTF8String ?: "ok"); \
            fflush(stdout); \
            if (stepErr) { [jb cleanUpPostExploitation]; return result; } \
        } while (0)
        JB_SELFTEST_STEP("showNonDefault", [jb showNonDefaultSystemApps]);
        JB_SELFTEST_STEP("devmode", [jb ensureDevModeEnabled]);
        JB_SELFTEST_STEP("jailbreakRoot", [env ensureJailbreakRootExists]);
        JB_SELFTEST_STEP("bootstrap", [env prepareBootstrap]);
        setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
        setenv("TERM", "xterm-256color", 1);
        JB_SELFTEST_STEP("bootlogo", [env updateBootLogo]);
        JB_SELFTEST_STEP("trustcache", [jb loadBasebinTrustcache]);
        JB_SELFTEST_STEP("launchdhook", [jb injectLaunchdHook]);
        [env setJailbroken:YES withVersion:[NSString stringWithContentsOfFile:JBROOT_PATH(@"/basebin/.version") encoding:NSUTF8StringEncoding error:nil]];
        JB_SELFTEST_STEP("protection", [jb applyProtection]);
        JB_SELFTEST_STEP("fakelib", [jb createFakeLib]);
        exec_cmd_trusted(JBROOT_PATH("/usr/bin/killall"), "-9", "iconservicesagent", NULL);
        setenv("NO_PASSWORD_PROMPT", "1", 1);
        JB_SELFTEST_STEP("finalizeBootstrap", [jb finalizeBootstrapIfNeeded]);
        JB_SELFTEST_STEP("duplicateApps", [jb ensureNoDuplicateApps]);
        JB_SELFTEST_STEP("cleanupPost", [jb cleanUpPostExploitation]);
#undef JB_SELFTEST_STEP
        if (getenv("DOPAMINE_TERMINUS_JB_SELFTEST_FINALIZE")) {
            printf("[jbselftest] finalize=triggered\n");
            fflush(stdout);
            [jb finalize];
        }
        result = 0;
    }
    return result;
}

int main(int argc, char * argv[]) {
    if (argc >= 3) {
        if (!strcmp(argv[1], "trollstore")) {
            if (!strcmp(argv[2], "delete-bootstrap")) {
                [[DOEnvironmentManager sharedManager] deleteBootstrap];
            }
            else if (!strcmp(argv[2], "hide-jailbreak")) {
                [[DOEnvironmentManager sharedManager] setJailbreakHidden:YES];
            }
            return 0;
        }
    }
    
    if (argc >= 2) {
        // Legacy, called by Dopamine 1.x before initiating a jbupdate
        // As updating from 1.x to 2.x is unsupported, just initiate a device reboot
        if (!strcmp(argv[1], "prepare_jbupdate")) {
            [[DOEnvironmentManager sharedManager] reboot];
            return 0;
        }
        if (!strcmp(argv[1], "terminus-state")) {
            @autoreleasepool {
                DOEnvironmentManager *env = [DOEnvironmentManager sharedManager];
                printf("[state] jailbroken=%d version=%s bootstrapped=%d root=%s jbroot=%d\n",
                       [env isJailbroken],
                       [env jailbrokenVersion].UTF8String ?: "(null)",
                       [env isBootstrapped],
                       gSystemInfo.jailbreakInfo.rootPath ?: "(null)",
                       [[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb/basebin/jbctl"]);
                fflush(stdout);
            }
            return 0;
        }
        if (!strcmp(argv[1], "terminus-selftest")) {
            @autoreleasepool {
                NSString *frameworkPath = [[NSBundle mainBundle].bundlePath
                    stringByAppendingPathComponent:@"Frameworks/Terminus.framework/Terminus"];
                void *handle = dlopen(frameworkPath.fileSystemRepresentation, RTLD_NOW);
                if (!handle) {
                    printf("[selftest] dlopen failed: %s\n", dlerror());
                    return 1;
                }
                int (*exploit_init)(const char *) = dlsym(handle, "exploit_init");
                int (*exploit_deinit)(void) = dlsym(handle, "exploit_deinit");
                int (*krw_kreadbuf)(uint64_t, void *, size_t) = dlsym(handle, "krw_kreadbuf");
                int (*krw_init)(void (^)(NSString *)) = dlsym(handle, "krw_init");
                DOKRWSelfTestInfo (*krw_info)(void) = dlsym(handle, "krw_info");
                NSString *(*krw_last_error)(void) = dlsym(handle, "krw_last_error");
                void (*krw_deinit)(void) = dlsym(handle, "krw_deinit");
                (void)krw_init;
                (void)krw_last_error;
                (void)krw_deinit;
                if (!exploit_init || !exploit_deinit || !krw_kreadbuf || !krw_info) {
                    printf("[selftest] missing symbols\n");
                    return 1;
                }
                int status = exploit_init("default");
                printf("[selftest] exploit_init=%d\n", status);
                if (status != 0) return 1;
                DOKRWSelfTestInfo info = krw_info();
                uint32_t magic = 0;
                int readStatus = krw_kreadbuf(info.kernelBase, &magic, sizeof(magic));
                printf("[selftest] slide=%#llx base=%#llx read=%d magic=%#x\n",
                       info.kernelSlide, info.kernelBase, readStatus, magic);
                int deinitStatus = exploit_deinit();
                printf("[selftest] exploit_deinit=%d\n", deinitStatus);
                return (readStatus == 0 && magic == MH_MAGIC_64 && deinitStatus == 0) ? 0 : 1;
            }
        }
        if (!strcmp(argv[1], "terminus-jb-selftest")) {
            setenv("DOPAMINE_TERMINUS_JB_SELFTEST", "1", 1);
            if (argc >= 3 && !strcmp(argv[2], "finalize")) {
                setenv("DOPAMINE_TERMINUS_JB_SELFTEST_FINALIZE", "1", 1);
            }
            goto launch_ui;
        }
    }
    
launch_ui:
    if ([DOEnvironmentManager sharedManager].isJailbroken) {
        setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/var/jb/sbin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/usr/bin", 1);
        setenv("TERM", "xterm-256color", 1);
    }
    
    NSString * appDelegateClassName;
    @autoreleasepool {
        // Setup code that might create autoreleased objects goes here.
        appDelegateClassName = NSStringFromClass([DOAppDelegate class]);
    }
    return UIApplicationMain(argc, argv, nil, appDelegateClassName);
}
