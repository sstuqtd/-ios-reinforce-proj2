#import "SecurityNativeBridge.h"

#import <CFNetwork/CFNetwork.h>
#import <Foundation/Foundation.h>
#import <TargetConditionals.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <sys/types.h>
#import <string.h>
#import <unistd.h>

static bool IsDebuggerAttachedInternal(void) {
    int mib[4];
    struct kinfo_proc info;
    size_t size = sizeof(info);
    memset(&info, 0, sizeof(info));

    mib[0] = CTL_KERN;
    mib[1] = KERN_PROC;
    mib[2] = KERN_PROC_PID;
    mib[3] = getpid();

    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0) {
        return false;
    }

    return (info.kp_proc.p_flag & P_TRACED) != 0;
}

static bool IsJailbrokenInternal(void) {
#if TARGET_OS_SIMULATOR
    return false;
#else
    NSArray<NSString *> *suspiciousPaths = @[
        @"/Applications/Cydia.app",
        @"/Library/MobileSubstrate/MobileSubstrate.dylib",
        @"/bin/bash",
        @"/usr/sbin/sshd",
        @"/etc/apt",
        @"/private/var/lib/apt/"
    ];

    NSFileManager *fileManager = [NSFileManager defaultManager];
    for (NSString *path in suspiciousPaths) {
        if ([fileManager fileExistsAtPath:path]) {
            return true;
        }
    }

    NSString *probeFile = [NSString stringWithFormat:@"/private/%@.txt", [[NSUUID UUID] UUIDString]];
    NSError *writeError = nil;
    [@"probe" writeToFile:probeFile atomically:YES encoding:NSUTF8StringEncoding error:&writeError];
    if (writeError == nil) {
        [fileManager removeItemAtPath:probeFile error:nil];
        return true;
    }

    return false;
#endif
}

static bool HasSuspiciousDylibInternal(void) {
    NSArray<NSString *> *tokens = @[
        @"frida",
        @"substrate",
        @"substitute",
        @"cycript",
        @"libhooker",
        @"sslkillswitch",
        @"cynject",
        @"tweakinject"
    ];

    uint32_t imageCount = _dyld_image_count();
    for (uint32_t i = 0; i < imageCount; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name == NULL) {
            continue;
        }

        NSString *imageName = [[NSString stringWithUTF8String:name] lowercaseString];
        if (imageName.length == 0) {
            continue;
        }

        for (NSString *token in tokens) {
            if ([imageName containsString:token]) {
                return true;
            }
        }
    }

    return false;
}

static bool IsProxyEnabledInternal(void) {
    CFDictionaryRef settingsRef = CFNetworkCopySystemProxySettings();
    if (settingsRef == NULL) {
        return false;
    }

    NSDictionary *settings = (__bridge NSDictionary *)settingsRef;
    NSNumber *httpEnabled = settings[(__bridge NSString *)kCFNetworkProxiesHTTPEnable];
    NSNumber *httpsEnabled = settings[(__bridge NSString *)kCFNetworkProxiesHTTPSEnable];
    BOOL isEnabled = [httpEnabled boolValue] || [httpsEnabled boolValue];

    CFRelease(settingsRef);
    return isEnabled;
}

int Sec_IsDebuggerAttached(void) {
    return IsDebuggerAttachedInternal() ? 1 : 0;
}

int Sec_IsJailbroken(void) {
    return IsJailbrokenInternal() ? 1 : 0;
}

int Sec_IsProxyEnabled(void) {
    return IsProxyEnabledInternal() ? 1 : 0;
}

int Sec_HasInjectedDylibs(void) {
    return HasSuspiciousDylibInternal() ? 1 : 0;
}

int Sec_HasHookRisk(void) {
    if (HasSuspiciousDylibInternal()) {
        return 1;
    }

    return IsDebuggerAttachedInternal() ? 1 : 0;
}

int Sec_DenyDebuggerAttach(void) {
#if defined(SECURITY_ENABLE_DENY_ATTACH) && SECURITY_ENABLE_DENY_ATTACH
    void *handle = dlopen(0, RTLD_GLOBAL | RTLD_NOW);
    if (handle == NULL) {
        return 0;
    }

    typedef int (*ptrace_ptr_t)(int request, pid_t pid, caddr_t addr, int data);
    ptrace_ptr_t ptracePtr = (ptrace_ptr_t)dlsym(handle, "ptrace");
    if (ptracePtr != NULL) {
        ptracePtr(31, 0, 0, 0);
        dlclose(handle);
        return 1;
    }

    dlclose(handle);
#endif
    return 0;
}
