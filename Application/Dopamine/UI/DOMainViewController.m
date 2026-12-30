//
//  DOMainViewController.m
//  Dopamine
//
//  Created by tomt000 on 08/01/2024.
//

#import "DOMainViewController.h"
#import "DOUIManager.h"
#import "DOEnvironmentManager.h"
#import "DOJailbreaker.h"
#import "DOGlobalAppearance.h"
#import "DOActionMenuButton.h"
#import "DOUpdateViewController.h"
#import "DOLogCrashViewController.h"
#import <pthread.h>
#import <sys/sysctl.h>
#import <sys/socket.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <libjailbreak/libjailbreak.h>

@interface DOMainViewController ()

@property DOJailbreakButton *jailbreakBtn;
@property NSArray<NSLayoutConstraint *> *jailbreakButtonConstraints;
@property DOActionMenuButton *updateButton;
@property(nonatomic) BOOL hideStatusBar;
@property(nonatomic) BOOL hideHomeIndicator;

@end

@implementation DOMainViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    [self setupStack];

    // Post-jailbreak diagnostics — dump to sandbox so retrievable via AFC
    if ([[DOEnvironmentManager sharedManager] isJailbroken]) {
        dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
            NSString *docDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
            NSMutableString *diag = [NSMutableString string];

            [diag appendString:@"=== POST-JB DIAGNOSTICS ===\n"];
            [diag appendFormat:@"uid=%d gid=%d pid=%d\n", getuid(), getgid(), getpid()];
            [diag appendFormat:@"isJailbroken=%d\n", [[DOEnvironmentManager sharedManager] isJailbroken]];

            // Check launchhook debug log at all possible paths
            NSArray *logPaths = @[@"/var/jb/basebin/launchhook_debug.log", @"/tmp/launchhook_debug.log", @"/var/tmp/launchhook_debug.log"];
            for (NSString *hookLog in logPaths) {
                BOOL hookLogExists = [[NSFileManager defaultManager] fileExistsAtPath:hookLog];
                [diag appendFormat:@"%@ exists: %d\n", hookLog, hookLogExists];
                if (hookLogExists) {
                    NSString *content = [NSString stringWithContentsOfFile:hookLog encoding:NSUTF8StringEncoding error:nil];
                    [diag appendFormat:@"--- launchhook log ---\n%@\n--- end ---\n", content ?: @"(unreadable)"];
                }
            }

            // Check key files
            NSArray *checkPaths = @[
                @"/var/jb/basebin/launchdhook.dylib",
                @"/var/jb/basebin/hookd",
                @"/var/jb/basebin/idownloadd",
                @"/var/jb/basebin/jbctl",
                @"/var/jb/basebin/boomerang",
                @"/var/jb/basebin/basebin.tc",
            ];
            for (NSString *p in checkPaths) {
                [diag appendFormat:@"exists %s: %d\n", p.UTF8String, [[NSFileManager defaultManager] fileExistsAtPath:p]];
            }

            // List basebin LaunchDaemons
            NSError *err = nil;
            NSArray *bbLD = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/var/jb/basebin/LaunchDaemons" error:&err];
            [diag appendFormat:@"basebin/LaunchDaemons: %@ (err=%@)\n", bbLD, err];

            // Read daemon plist contents to check @JBROOT@ replacement
            for (NSString *plistName in bbLD) {
                NSString *plistPath = [@"/var/jb/basebin/LaunchDaemons" stringByAppendingPathComponent:plistName];
                NSString *content = [NSString stringWithContentsOfFile:plistPath encoding:NSUTF8StringEncoding error:nil];
                [diag appendFormat:@"--- %@ ---\n%@\n", plistName, content ?: @"(unreadable)"];
            }

            // Check fakelib bind mount — is patched dyld active?
            NSString *fakelibDyld = @"/var/jb/basebin/.fakelib/dyld";
            NSString *usrLibDyld = @"/usr/lib/dyld";
            BOOL fakelibExists = [[NSFileManager defaultManager] fileExistsAtPath:fakelibDyld];
            [diag appendFormat:@"fakelib dyld exists: %d\n", fakelibExists];

            // Check if /usr/lib/dyld is the patched version by reading first bytes
            NSData *dyldHead = [NSData dataWithContentsOfFile:usrLibDyld];
            NSData *fakelibHead = [NSData dataWithContentsOfFile:fakelibDyld];
            if (dyldHead.length > 0 && fakelibHead.length > 0) {
                NSUInteger cmpLen = MIN(MIN(dyldHead.length, fakelibHead.length), (NSUInteger)4096);
                BOOL dyldMatch = (memcmp(dyldHead.bytes, fakelibHead.bytes, cmpLen) == 0);
                [diag appendFormat:@"/usr/lib/dyld matches fakelib dyld (first 4k): %d\n", dyldMatch];
            }

            // Check if the gen/dyld exists (the actual patched binary)
            NSString *genDyld = @"/var/jb/basebin/gen/dyld";
            BOOL genDyldExists = [[NSFileManager defaultManager] fileExistsAtPath:genDyld];
            [diag appendFormat:@"gen/dyld exists: %d\n", genDyldExists];

            // Check fakelib symlinks
            NSString *fakelibDyldDest = [[NSFileManager defaultManager] destinationOfSymbolicLinkAtPath:fakelibDyld error:nil];
            [diag appendFormat:@"fakelib/dyld symlink -> %@\n", fakelibDyldDest ?: @"(not a symlink or error)"];

            // Check mount info for /usr/lib
            FILE *mnt = popen("mount 2>&1 | grep -i 'usr/lib' || echo '(no /usr/lib mount)'", "r");
            if (mnt) {
                char buf[4096];
                [diag appendString:@"--- mount (usr/lib) ---\n"];
                while (fgets(buf, sizeof(buf), mnt)) {
                    [diag appendFormat:@"%s", buf];
                }
                pclose(mnt);
                [diag appendString:@"--- end ---\n"];
            }

            // Check systemhook in fakelib
            NSString *fakelibSyshook = @"/var/jb/basebin/.fakelib/systemhook.dylib";
            NSString *fakelibSyshookDest = [[NSFileManager defaultManager] destinationOfSymbolicLinkAtPath:fakelibSyshook error:nil];
            [diag appendFormat:@"fakelib/systemhook.dylib -> %@\n", fakelibSyshookDest ?: @"(not a symlink or error)"];

            // Check launchhook symlink in fakelib
            NSString *fakelibLaunchhook = @"/var/jb/basebin/.fakelib/launchhook.dylib";
            NSString *fakelibLaunchhookDest = [[NSFileManager defaultManager] destinationOfSymbolicLinkAtPath:fakelibLaunchhook error:nil];
            [diag appendFormat:@"fakelib/launchhook.dylib -> %@\n", fakelibLaunchhookDest ?: @"(MISSING - not created)"];
            [diag appendFormat:@"/usr/lib/launchhook.dylib exists: %d\n", [[NSFileManager defaultManager] fileExistsAtPath:@"/usr/lib/launchhook.dylib"]];

            // List /usr/lib/ first few entries to see if it's the fakelib
            NSArray *usrLibContents = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@"/usr/lib" error:nil];
            [diag appendFormat:@"/usr/lib has systemhook.dylib: %d\n", [usrLibContents containsObject:@"systemhook.dylib"]];
            [diag appendFormat:@"/usr/lib has launchhook.dylib: %d\n", [usrLibContents containsObject:@"launchhook.dylib"]];

            // Check launchd's envp via sysctl (proc_info)
            FILE *envCheck = popen("ps -p 1 -E 2>&1 | head -5", "r");
            if (envCheck) {
                char buf[4096];
                [diag appendString:@"--- launchd env (ps -p 1 -E) ---\n"];
                while (fgets(buf, sizeof(buf), envCheck)) {
                    [diag appendFormat:@"%s", buf];
                }
                pclose(envCheck);
                [diag appendString:@"--- end ---\n"];
            }

            // Check running processes for jb daemons (use full path)
            FILE *ps = popen("/var/jb/basebin/jbctl 2>&1 || echo 'jbctl not runnable'", "r");
            if (ps) {
                char buf[4096];
                [diag appendString:@"--- jbctl test ---\n"];
                while (fgets(buf, sizeof(buf), ps)) {
                    [diag appendFormat:@"%s", buf];
                }
                pclose(ps);
                [diag appendString:@"--- end ---\n"];
            }

            // Check SYSTEM domain for jb daemons (need root for this)
            FILE *lc = popen("launchctl print system 2>&1 | head -50", "r");
            if (lc) {
                char buf[4096];
                [diag appendString:@"--- launchctl print system ---\n"];
                while (fgets(buf, sizeof(buf), lc)) {
                    [diag appendFormat:@"%s", buf];
                }
                pclose(lc);
                [diag appendString:@"--- end ---\n"];
            }

            // Try to connect to idownloadd port 1337
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock >= 0) {
                struct sockaddr_in addr;
                memset(&addr, 0, sizeof(addr));
                addr.sin_family = AF_INET;
                addr.sin_port = htons(1337);
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

                struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
                setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

                int cr = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
                [diag appendFormat:@"connect localhost:1337 (idownloadd): %s\n", cr == 0 ? "SUCCESS" : strerror(errno)];
                close(sock);
            }

            // Check if this process has DYLD_INSERT_LIBRARIES set
            const char *myDyldInsert = getenv("DYLD_INSERT_LIBRARIES");
            [diag appendFormat:@"my DYLD_INSERT_LIBRARIES: %s\n", myDyldInsert ?: "(null)"];

            // Check launch_log.txt (spawn hook log)
            NSString *launchLog = [NSString stringWithContentsOfFile:@"/var/mobile/launch_log.txt" encoding:NSUTF8StringEncoding error:nil];
            if (launchLog) {
                NSArray *lines = [launchLog componentsSeparatedByString:@"\n"];
                NSUInteger count = lines.count;
                [diag appendFormat:@"launch_log.txt: %lu lines\n", (unsigned long)count];
                NSUInteger start = count > 20 ? count - 20 : 0;
                [diag appendString:@"--- last 20 lines of launch_log ---\n"];
                for (NSUInteger i = start; i < count; i++) {
                    [diag appendFormat:@"%@\n", lines[i]];
                }
                [diag appendString:@"--- end ---\n"];
            } else {
                [diag appendString:@"launch_log.txt: NOT FOUND (spawn hook not firing)\n"];
            }

            // Check if hookd process is running
            FILE *hookdPs = popen("ps aux 2>&1 | grep -E 'hookd|idownloadd|jailbreakd' | grep -v grep", "r");
            if (hookdPs) {
                char buf[4096];
                [diag appendString:@"--- jb daemon processes ---\n"];
                while (fgets(buf, sizeof(buf), hookdPs)) {
                    [diag appendFormat:@"%s", buf];
                }
                pclose(hookdPs);
                [diag appendString:@"--- end ---\n"];
            }

            // Copy systemhook_load.log to app Documents for AFC pull
            NSString *shLog = [NSString stringWithContentsOfFile:@"/var/jb/basebin/systemhook_load.log" encoding:NSUTF8StringEncoding error:nil];
            if (shLog) {
                [shLog writeToFile:[docDir stringByAppendingPathComponent:@"systemhook_load.log"]
                        atomically:YES encoding:NSUTF8StringEncoding error:nil];
                [diag appendFormat:@"systemhook_load.log: %lu bytes (copied to Documents)\n", (unsigned long)[shLog length]];
            } else {
                [diag appendString:@"systemhook_load.log: NOT FOUND\n"];
            }

            [diag appendString:@"=== END DIAGNOSTICS ===\n"];

            [diag writeToFile:[docDir stringByAppendingPathComponent:@"post_jb_diag.log"]
                   atomically:YES encoding:NSUTF8StringEncoding error:nil];
        });
    }
}

-(void)setupStack
{
    UIStackView *stackView = [[UIStackView alloc] init];
    [stackView setAxis:UILayoutConstraintAxisVertical];
    [stackView setAlignment:UIStackViewAlignmentTrailing];
    [stackView setDistribution:UIStackViewDistributionEqualSpacing];
    [stackView setTranslatesAutoresizingMaskIntoConstraints:NO];

    [self.view addSubview:stackView];


    int statusBarHeight = fmax(15, [[UIApplication sharedApplication] keyWindow].safeAreaInsets.top - 20);

    [NSLayoutConstraint activateConstraints:@[
        [stackView.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:statusBarHeight],//-35
        [stackView.heightAnchor constraintEqualToAnchor:self.view.heightAnchor multiplier:[DOGlobalAppearance isHomeButtonDevice] ? 0.78 : 0.73]
    ]];

    if ([[UIDevice currentDevice] userInterfaceIdiom] == UIUserInterfaceIdiomPad)
    {
        NSLayoutConstraint *relativeWidthConstraint = [stackView.widthAnchor constraintEqualToAnchor:self.view.widthAnchor multiplier:0.8];
        relativeWidthConstraint.priority = UILayoutPriorityDefaultHigh;
        NSLayoutConstraint *maxWidthConstraint = [stackView.widthAnchor constraintLessThanOrEqualToConstant:UI_IPAD_MAX_WIDTH];
        maxWidthConstraint.priority = UILayoutPriorityRequired;

        [NSLayoutConstraint activateConstraints:@[
            relativeWidthConstraint,
            maxWidthConstraint,
            [stackView.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor]
        ]];
    }
    else
    {
        [NSLayoutConstraint activateConstraints:@[
            [stackView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:UI_PADDING],
            [stackView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-UI_PADDING],
        ]];
    }

    //Header
    DOHeaderView *headerView = [[DOHeaderView alloc] initWithImage: [UIImage imageNamed:@"Dopamine"] subtitles: @[
        [DOGlobalAppearance mainSubtitleString:[[DOEnvironmentManager sharedManager] versionSupportString]],
        [DOGlobalAppearance secondarySubtitleString:DOLocalizedString(@"Credits_Made_By")],
    ]];
    
    [stackView addArrangedSubview:headerView];

    [NSLayoutConstraint activateConstraints:@[
        [headerView.leadingAnchor constraintEqualToAnchor:stackView.leadingAnchor constant:5],
        [headerView.trailingAnchor constraintEqualToAnchor:stackView.trailingAnchor]
    ]];
    
    //Action Menu
    DOActionMenuView *actionView = [[DOActionMenuView alloc] initWithActions:@[
        [UIAction actionWithTitle:DOLocalizedString(@"Menu_Settings_Title") image:[UIImage systemImageNamed:@"gearshape" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]] identifier:@"settings" handler:^(__kindof UIAction * _Nonnull action) {
            [self.navigationController pushViewController:[[DOSettingsController alloc] init] animated:YES];
        }],
        [UIAction actionWithTitle:DOLocalizedString(@"Menu_Restart_SpringBoard_Title") image:[UIImage systemImageNamed:@"arrow.clockwise" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]] identifier:@"respring" handler:^(__kindof UIAction * _Nonnull action) {
            [self fadeToBlack:^{
                [[DOEnvironmentManager sharedManager] respring];
            }];
        }],
        [UIAction actionWithTitle:DOLocalizedString(@"Menu_Reboot_Userspace_Title") image:[UIImage systemImageNamed:@"arrow.clockwise.circle" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]] identifier:@"reboot-userspace" handler:^(__kindof UIAction * _Nonnull action) {
            [self fadeToBlack:^{
                [[DOEnvironmentManager sharedManager] rebootUserspace];
            }];
        }],
        [UIAction actionWithTitle:DOLocalizedString(@"Menu_Credits_Title") image:[UIImage systemImageNamed:@"info.circle" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]] identifier:@"credits" handler:^(__kindof UIAction * _Nonnull action) {
            [self.navigationController pushViewController:[[DOCreditsViewController alloc] init] animated:YES];
        }]
    ] delegate:self];
    
    [stackView addArrangedSubview: actionView];

    [NSLayoutConstraint activateConstraints:@[
        [actionView.leadingAnchor constraintEqualToAnchor:stackView.leadingAnchor],
        [actionView.trailingAnchor constraintEqualToAnchor:stackView.trailingAnchor],
    ]];
    
    
    UIView *buttonPlaceHolder = [[UIView alloc] init];
    [buttonPlaceHolder setTranslatesAutoresizingMaskIntoConstraints:NO];
    [stackView addArrangedSubview:buttonPlaceHolder];
    [NSLayoutConstraint activateConstraints:@[
        [buttonPlaceHolder.heightAnchor constraintEqualToConstant:60]
    ]];
    
    //Jailbreak Button
    BOOL isJailbroken = [[DOEnvironmentManager sharedManager] isJailbroken] || [[DOEnvironmentManager sharedManager] isJailbrokenWithOtherJailbreak];
    BOOL isSupported = [[DOEnvironmentManager sharedManager] isSupported];

    NSString *jailbreakButtonTitle = [self jailbreakButtonTitle];
        
    UIImage *jailbreakButtonImage;
    if (isSupported)
        jailbreakButtonImage = [UIImage systemImageNamed:@"lock.open" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]];
    else
        jailbreakButtonImage = [UIImage systemImageNamed:@"lock.slash" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]];
    
    self.jailbreakBtn = [[DOJailbreakButton alloc] initWithAction: [UIAction actionWithTitle:jailbreakButtonTitle image:jailbreakButtonImage identifier:@"jailbreak" handler:^(__kindof UIAction * _Nonnull action) {
        [actionView hide];
        [self.jailbreakBtn expandButton: self.jailbreakButtonConstraints];

        self.updateButton.userInteractionEnabled = NO;
        [UIView animateWithDuration:0.75 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:2.0  options: UIViewAnimationOptionCurveEaseInOut animations:^{
            [headerView setTransform:CGAffineTransformMakeTranslation(0, -25)];
            self.updateButton.alpha = 0;
        } completion:nil];
        
        [self startJailbreak];
        
    }]];
    self.jailbreakBtn.enabled = !isJailbroken && isSupported;

    [self.view addSubview:self.jailbreakBtn];

    [NSLayoutConstraint activateConstraints:(self.jailbreakButtonConstraints = @[
        [self.jailbreakBtn.leadingAnchor constraintEqualToAnchor:stackView.leadingAnchor],
        [self.jailbreakBtn.trailingAnchor constraintEqualToAnchor:stackView.trailingAnchor],
        [self.jailbreakBtn.heightAnchor constraintEqualToAnchor:buttonPlaceHolder.heightAnchor],
        [self.jailbreakBtn.centerYAnchor constraintEqualToAnchor:buttonPlaceHolder.centerYAnchor]
    ])];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 0.1 * NSEC_PER_SEC), dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_LOW, 0), ^{
        if ([[DOUIManager sharedInstance] environmentUpdateAvailable])
        {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self setupUpdateAvailable:YES];
            });
        }
        else if ([[DOUIManager sharedInstance] isUpdateAvailable])
        {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self setupUpdateAvailable:NO];
            });
        }
    });
}

- (NSString *)jailbreakButtonTitle
{
    BOOL isJailbroken = [[DOEnvironmentManager sharedManager] isJailbroken];
    BOOL isSupported = [[DOEnvironmentManager sharedManager] isSupported];
    BOOL removeJailbreakEnabled = [[DOPreferenceManager sharedManager] boolPreferenceValueForKey:@"removeJailbreakEnabled" fallback:NO];

    NSString *jailbreakButtonTitle = DOLocalizedString(@"Button_Jailbreak_Title");
    if (!isSupported)
        jailbreakButtonTitle = DOLocalizedString(@"Unsupported");
    else if (isJailbroken)
        jailbreakButtonTitle = DOLocalizedString(@"Status_Title_Jailbroken");
    else if (removeJailbreakEnabled)
        jailbreakButtonTitle = DOLocalizedString(@"Button_Remove_Jailbreak");
    
    return jailbreakButtonTitle;
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    [self.jailbreakBtn.button setTitle:[self jailbreakButtonTitle] forState:UIControlStateNormal];
}

- (void)startJailbreak
{
    DOJailbreaker *jailbreaker = [[DOJailbreaker alloc] init];

    [[DOUIManager sharedInstance] startLogCapture];
    
    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0), ^{
        if ([jailbreaker contiguousMappingWorkaroundNeeded]) {
            
            cpu_subtype_t cpuFamily = 0;
            size_t cpuFamilySize = sizeof(cpuFamily);
            sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0);
            NSString *workaroundMessage = DOLocalizedString(@"Respring_Required_Message");
            if (cpuFamily == CPUFAMILY_ARM_TYPHOON) {
                workaroundMessage = [workaroundMessage stringByAppendingString:[NSString stringWithFormat:@"\n\n%@", DOLocalizedString(@"Respring_Required_Notice_A8")]];
            }

            UIAlertController *contiguousMappingWorkaroundAlertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Respring_Required") message:workaroundMessage preferredStyle:UIAlertControllerStyleAlert];
            
            UIAlertAction *cancelAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Respring_Cancel") style:UIAlertActionStyleCancel handler:^(UIAlertAction * _Nonnull action) {
                exit(0);
            }];
            
            UIAlertAction *workaroundAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Apply_Workaround") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
                [jailbreaker applyContiguousMappingWorkaround];
            }];
            
            [contiguousMappingWorkaroundAlertController addAction:cancelAction];
            [contiguousMappingWorkaroundAlertController addAction:workaroundAction];
            contiguousMappingWorkaroundAlertController.preferredAction = workaroundAction;

            dispatch_async(dispatch_get_main_queue(), ^{
                [self presentViewController:contiguousMappingWorkaroundAlertController animated:YES completion:nil];
            });
            return;
        }

        //We need to get the preconfig mutex to start the jailbreak (self.jailbreakBtn.canStartJailbreak)
        [self.jailbreakBtn lockMutex];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.hideHomeIndicator = YES;
        });

        NSError *error;
        BOOL didRemove = NO;
        BOOL showLogs = YES;
        [jailbreaker runWithError:&error didRemoveJailbreak:&didRemove showLogs:&showLogs];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error && showLogs) {
                [[DOUIManager sharedInstance] sendLog:[NSString stringWithFormat:@"Jailbreak failed with error: %@", error] debug:NO];
                [self.navigationController pushViewController:[[DOLogCrashViewController alloc] initWithTitle:[error localizedDescription]] animated:YES];
            }
            else if (error && !showLogs) {
                // Used when there is an error that is explainable in such detail that additional logs are not needed
                UIAlertController *alertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Log_Error") message:[error localizedDescription] preferredStyle:UIAlertControllerStyleAlert];
                UIAlertAction *rebootAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Reboot") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
                    exec_cmd_trusted(JBROOT_PATH("/sbin/reboot"), NULL);
                }];
                [alertController addAction:rebootAction];
                [self presentViewController:alertController animated:YES completion:nil];
            }
            else if (didRemove) {
                UIAlertController *alertController = [UIAlertController alertControllerWithTitle:DOLocalizedString(@"Removed_Jailbreak_Alert_Title") message:DOLocalizedString(@"Removed_Jailbreak_Alert_Message") preferredStyle:UIAlertControllerStyleAlert];
                UIAlertAction *rebootAction = [UIAlertAction actionWithTitle:DOLocalizedString(@"Button_Close") style:UIAlertActionStyleDefault handler:^(UIAlertAction * _Nonnull action) {
                    exit(0);
                }];
                [alertController addAction:rebootAction];
                [self presentViewController:alertController animated:YES completion:nil];
            }
            else {
                // No errors
                [[DOUIManager sharedInstance] completeJailbreak];
                [self fadeToBlack: ^{
                    [jailbreaker finalize];
                }];
            }
        });
        [self.jailbreakBtn unlockMutex];
    });
}

-(void)setupUpdateAvailable:(BOOL)environmentUpdate
{
    if (self.jailbreakBtn.didExpand)
        return;

    NSString *title = environmentUpdate ? DOLocalizedString(@"Button_Update_Environment") : DOLocalizedString(@"Button_Update_Available");
    
    NSString *releaseFrom = [[DOUIManager sharedInstance] getLaunchedReleaseTag];
    NSString *releaseTo = [[DOUIManager sharedInstance] getLatestReleaseTag];

    if (environmentUpdate)
    {
        releaseFrom = [[DOEnvironmentManager sharedManager] jailbrokenVersion];
        releaseTo = [[DOUIManager sharedInstance] getLaunchedReleaseTag];
    }

    self.updateButton = [DOActionMenuButton buttonWithAction:[UIAction actionWithTitle:title image:[UIImage systemImageNamed:@"arrow.down.circle" withConfiguration:[DOGlobalAppearance smallIconImageConfiguration]] identifier:@"update-available" handler:^(__kindof UIAction * _Nonnull action) {
        [self.navigationController pushViewController:[[DOUpdateViewController alloc] initFromTag:releaseFrom toTag:releaseTo] animated:YES];
    }] chevron:NO];

    self.updateButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.updateButton];

    [NSLayoutConstraint activateConstraints:@[
        [self.updateButton.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [self.updateButton.heightAnchor constraintEqualToConstant:30],
        [self.updateButton.bottomAnchor constraintEqualToAnchor:self.jailbreakBtn.topAnchor constant:[DOGlobalAppearance isHomeButtonDevice] ? -10 : -20]
    ]];

    [self.updateButton setTransform:CGAffineTransformMakeTranslation(0, 25)];
    [self.updateButton setAlpha:0];
    [UIView animateWithDuration:0.5 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:2.0  options: UIViewAnimationOptionCurveEaseInOut animations:^{
        [self.updateButton setTransform:CGAffineTransformIdentity];
        [self.updateButton setAlpha:1];
    } completion:nil];
}

-(void)simulateJailbreak
{
    // Let's simulate a "jailbreak" using grand central dispatch

    DOUIManager *uiManager = [DOUIManager sharedInstance];

    static BOOL didFinish = NO; //not thread safe lol
    

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [uiManager completeJailbreak];
        [uiManager sendLog:@"Rebooting Userspace" debug: NO];
        didFinish = YES;
        [self fadeToBlack: ^{

        }];
    });

    dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
        [NSThread sleepForTimeInterval:0.2];
        [uiManager sendLog:@"Launching kexploitd" debug: NO];
        [NSThread sleepForTimeInterval:0.5];
        [uiManager sendLog:@"Launching oobPCI" debug: NO];
        [NSThread sleepForTimeInterval:0.15];
        [uiManager sendLog:@"Gaining r/w" debug: NO];
        [NSThread sleepForTimeInterval:0.8];
        [uiManager sendLog:@"Patchfinding" debug: NO];
        NSArray *types = @[@"AMFI", @"PAC", @"KTRR", @"KPP", @"PPL", @"KPF", @"APRR", @"AMCC", @"PAN", @"PXN", @"ASLR", @"OPA"]; //Ever heard of the legendary opa bypass
        while (true)
        {
            [NSThread sleepForTimeInterval:0.6 * rand() / RAND_MAX];
            if (didFinish) break;
            NSString *type = types[arc4random_uniform((uint32_t)types.count)];
            [uiManager sendLog:[NSString stringWithFormat:@"Bypassing %@", type] debug: NO];
        }
    });
}

- (void)fadeToBlack:(void (^)(void))completion
{
    static bool didFade = false;
    if (didFade)
        return;
    didFade = true;
    UIView *mainView = self.parentViewController.view;
    float deviceCornerRadius = [[[UIScreen mainScreen] valueForKey:@"_displayCornerRadius"] floatValue];

    mainView.layer.cornerRadius = deviceCornerRadius;
    mainView.layer.cornerCurve = kCACornerCurveContinuous;
    mainView.layer.masksToBounds = YES;
    
    self.hideStatusBar = YES;

    [UIView animateWithDuration:0.5 delay:0 usingSpringWithDamping:0.9 initialSpringVelocity:2.0 options: UIViewAnimationOptionCurveEaseInOut animations:^{
        mainView.transform = CGAffineTransformMakeScale(0.9, 0.9);
        mainView.alpha = 0.0;
    } completion:^(BOOL success) {
        completion();
    }];
}

#pragma mark - Action Menu Delegate

- (BOOL)actionMenuShowsChevronForAction:(UIAction *)action
{
    if ([action.identifier isEqualToString:@"settings"] || [action.identifier isEqualToString:@"credits"]) return YES;
    return NO;
}

- (BOOL)actionMenuActionIsEnabled:(UIAction *)action
{
    if ([action.identifier isEqualToString:@"respring"] || [action.identifier isEqualToString:@"reboot-userspace"]) {
        return [[DOEnvironmentManager sharedManager] isJailbroken];
    }
    return YES;
}

#pragma mark - Status Bar

- (UIStatusBarStyle)preferredStatusBarStyle
{
    return UIStatusBarStyleLightContent;
}

- (BOOL)prefersStatusBarHidden
{
    return self.hideStatusBar;
}

- (BOOL)prefersHomeIndicatorAutoHidden
{
    return self.hideHomeIndicator;
}

- (void)setHideStatusBar:(BOOL)hideStatusBar
{
    _hideStatusBar = hideStatusBar;
    [self setNeedsStatusBarAppearanceUpdate];
}

- (void)setHideHomeIndicator:(BOOL)hideHomeIndicator
{
    _hideHomeIndicator = hideHomeIndicator;
    [self setNeedsUpdateOfHomeIndicatorAutoHidden];
}

@end
