// macOS LocalAuthentication (Q21) and Security.framework dynamic/static code validation (Q22).
// Compiled only on target_os = "macos" by build.rs using ARC.

#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <stdint.h>
#include <string.h>

static void copy_cstr(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strnlen(src, cap - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void copy_nsstring(NSString *str, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return;
    }
    if (!str) {
        dst[0] = '\0';
        return;
    }
    const char *utf8 = [str UTF8String];
    copy_cstr(utf8, dst, cap);
}

// Evaluate a fresh LAContext with LAPolicyDeviceOwnerAuthentication and a hard timeout (Q21).
// Returns:
//   0  -> authenticated
//  -1  -> denied or unavailable
//  -2  -> timed out
int32_t patmat_la_authenticate(
    const char *reason_utf8,
    uint32_t timeout_secs,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", err_buf, err_cap);
        LAContext *ctx = [[LAContext alloc] init];
        if (!ctx) {
            copy_cstr("failed to allocate LAContext", err_buf, err_cap);
            return -1;
        }
        ctx.touchIDAuthenticationAllowableReuseDuration = 0.0;

        NSError *canErr = nil;
        if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&canErr]) {
            NSString *msg = canErr ? [canErr localizedDescription] : @"LocalAuthentication unavailable";
            copy_nsstring(msg, err_buf, err_cap);
            return -1;
        }

        NSString *reason = reason_utf8
            ? [NSString stringWithUTF8String:reason_utf8]
            : @"Authorize patmat management operation";
        if (!reason || [reason length] == 0) {
            reason = @"Authorize patmat management operation";
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block BOOL authed = NO;
        __block NSString *evalErrMsg = nil;

        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable error) {
            authed = success;
            if (!success && error) {
                evalErrMsg = [error localizedDescription];
            }
            dispatch_semaphore_signal(sem);
        }];

        uint64_t wait_secs = timeout_secs > 0 ? (uint64_t)timeout_secs : 60;
        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait_secs * NSEC_PER_SEC));
        long waited = dispatch_semaphore_wait(sem, deadline);
        if (waited != 0) {
            [ctx invalidate];
            copy_cstr("local user authentication timed out", err_buf, err_cap);
            return -2;
        }

        if (!authed) {
            copy_nsstring(evalErrMsg ?: @"local user authentication denied", err_buf, err_cap);
            return -1;
        }
        return 0;
    }
}

// Verify a signed macOS application bundle and extract its designated requirement and identifier (Q22).
// Returns 0 on success, non-zero OSStatus on failure.
int32_t patmat_sec_inspect_app_bundle(
    const char *app_path_utf8,
    char *req_out,
    size_t req_cap,
    char *bundle_id_out,
    size_t bundle_cap,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", req_out, req_cap);
        copy_cstr("", bundle_id_out, bundle_cap);
        copy_cstr("", err_buf, err_cap);

        if (!app_path_utf8 || app_path_utf8[0] == '\0') {
            copy_cstr("application path is empty", err_buf, err_cap);
            return -1;
        }

        NSString *pathStr = [NSString stringWithUTF8String:app_path_utf8];
        if (!pathStr) {
            copy_cstr("application path is not valid UTF-8", err_buf, err_cap);
            return -1;
        }
        NSURL *url = [NSURL fileURLWithPath:pathStr];

        SecStaticCodeRef staticCode = NULL;
        OSStatus st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticCode);
        if (st != errSecSuccess || !staticCode) {
            copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, NULL);
        if (st != errSecSuccess) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"application code signature invalid (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        SecRequirementRef req = NULL;
        st = SecCodeCopyDesignatedRequirement(staticCode, kSecCSDefaultFlags, &req);
        if (st != errSecSuccess || !req) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyDesignatedRequirement failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        CFStringRef reqStr = NULL;
        st = SecRequirementCopyString(req, kSecCSDefaultFlags, &reqStr);
        CFRelease(req);
        if (st != errSecSuccess || !reqStr) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCopyString failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }
        copy_nsstring((__bridge NSString *)reqStr, req_out, req_cap);
        CFRelease(reqStr);

        CFDictionaryRef signingInfo = NULL;
        if (SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &signingInfo) == errSecSuccess && signingInfo) {
            CFStringRef ident = CFDictionaryGetValue(signingInfo, kSecCodeInfoIdentifier);
            if (ident && CFGetTypeID(ident) == CFStringGetTypeID()) {
                copy_nsstring((__bridge NSString *)ident, bundle_id_out, bundle_cap);
            }
            CFRelease(signingInfo);
        }

        CFRelease(staticCode);
        return 0;
    }
}

// Dynamically validate a running process PID against a recorded designated requirement string (Q22).
// Returns 0 iff the running process satisfies `req_utf8`.
int32_t patmat_sec_verify_pid_requirement(
    int32_t pid,
    const char *req_utf8,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", err_buf, err_cap);
        if (pid <= 0 || !req_utf8 || req_utf8[0] == '\0') {
            copy_cstr("invalid pid or empty requirement", err_buf, err_cap);
            return -1;
        }

        NSString *reqNs = [NSString stringWithUTF8String:req_utf8];
        if (!reqNs) {
            copy_cstr("requirement is not valid UTF-8", err_buf, err_cap);
            return -1;
        }

        SecRequirementRef req = NULL;
        OSStatus st = SecRequirementCreateWithString((__bridge CFStringRef)reqNs, kSecCSDefaultFlags, &req);
        if (st != errSecSuccess || !req) {
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        NSDictionary *attrs = @{ (__bridge NSString *)kSecGuestAttributePid: @(pid) };
        SecCodeRef guest = NULL;
        st = SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs, kSecCSDefaultFlags, &guest);
        if (st != errSecSuccess || !guest) {
            CFRelease(req);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyGuestWithAttributes failed for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        st = SecCodeCheckValidity(guest, kSecCSDefaultFlags, req);
        CFRelease(guest);
        CFRelease(req);
        if (st != errSecSuccess) {
            copy_nsstring([NSString stringWithFormat:@"SecCodeCheckValidity rejected pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return (int32_t)st;
        }
        return 0;
    }
}
