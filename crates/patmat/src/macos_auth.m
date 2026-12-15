// macOS LocalAuthentication (Q21) and Security.framework dynamic/static code validation (Q22, P0-A, P0-B).
// Compiled only on target_os = "macos" by build.rs using ARC with `-Wall -Wextra -Werror`.

#define __STDC_WANT_LIB_EXT1__ 1
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <limits.h>
#include <mach-o/fat.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

static inline int32_t fail_osstatus(OSStatus st) {
    return (st != errSecSuccess) ? (int32_t)st : -1;
}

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

static void copy_cfdata_hex(CFDataRef data, char *dst, size_t cap) {
    if (!dst || cap == 0) {
        return;
    }
    dst[0] = '\0';
    if (!data || CFGetTypeID(data) != CFDataGetTypeID()) {
        return;
    }
    CFIndex len = CFDataGetLength(data);
    if (len <= 0) {
        return;
    }
    const uint8_t *bytes = CFDataGetBytePtr(data);
    if (!bytes) {
        return;
    }
    static const char kHex[] = "0123456789abcdef";
    size_t out_idx = 0;
    for (CFIndex i = 0; i < len && out_idx + 2 < cap; i++) {
        uint8_t b = bytes[i];
        dst[out_idx++] = kHex[(b >> 4) & 0x0f];
        dst[out_idx++] = kHex[b & 0x0f];
    }
    dst[out_idx] = '\0';
}

static void extract_signing_info_fields(
    CFDictionaryRef signingInfo,
    char *bundle_id_out,
    size_t bundle_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    char *cdhash_out,
    size_t cdhash_cap,
    uint32_t *flags_out,
    int fallback_bundle_to_signing
) {
    copy_cstr("", bundle_id_out, bundle_cap);
    copy_cstr("", signing_id_out, signing_cap);
    copy_cstr("", team_id_out, team_cap);
    copy_cstr("", cdhash_out, cdhash_cap);
    if (flags_out) {
        *flags_out = 0;
    }
    if (!signingInfo) {
        return;
    }

    CFStringRef ident = CFDictionaryGetValue(signingInfo, kSecCodeInfoIdentifier);
    if (ident && CFGetTypeID(ident) == CFStringGetTypeID()) {
        copy_nsstring((__bridge NSString *)ident, signing_id_out, signing_cap);
    }

    CFDictionaryRef plist = CFDictionaryGetValue(signingInfo, kSecCodeInfoPList);
    if (plist && CFGetTypeID(plist) == CFDictionaryGetTypeID()) {
        CFStringRef bid = CFDictionaryGetValue(plist, CFSTR("CFBundleIdentifier"));
        if (bid && CFGetTypeID(bid) == CFStringGetTypeID()) {
            copy_nsstring((__bridge NSString *)bid, bundle_id_out, bundle_cap);
        }
    }
    if (fallback_bundle_to_signing && bundle_id_out && bundle_cap > 0 && bundle_id_out[0] == '\0' && signing_id_out && signing_id_out[0] != '\0') {
        copy_cstr(signing_id_out, bundle_id_out, bundle_cap);
    }

    CFStringRef team = CFDictionaryGetValue(signingInfo, kSecCodeInfoTeamIdentifier);
    if (team && CFGetTypeID(team) == CFStringGetTypeID()) {
        copy_nsstring((__bridge NSString *)team, team_id_out, team_cap);
    }

    CFDataRef unique = CFDictionaryGetValue(signingInfo, kSecCodeInfoUnique);
    if (unique) {
        copy_cfdata_hex(unique, cdhash_out, cdhash_cap);
    }

    CFNumberRef flagsNum = CFDictionaryGetValue(signingInfo, kSecCodeInfoFlags);
    if (flags_out && flagsNum && CFGetTypeID(flagsNum) == CFNumberGetTypeID()) {
        int64_t val = 0;
        if (CFNumberGetValue(flagsNum, kCFNumberSInt64Type, &val)) {
            *flags_out = (uint32_t)val;
        }
    }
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

// Verify a signed macOS application bundle against `expected_policy_req_utf8` using
// Security.framework and extract its full designated requirement, bundle ID, signing ID,
// Team ID, CDHash, and signing flags (Q22, P0-A).
// Returns 0 on success, non-zero OSStatus on failure.
int32_t patmat_sec_inspect_app_bundle(
    const char *app_path_utf8,
    const char *expected_policy_req_utf8,
    char *req_out,
    size_t req_cap,
    char *bundle_id_out,
    size_t bundle_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    char *cdhash_out,
    size_t cdhash_cap,
    uint32_t *flags_out,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", req_out, req_cap);
        copy_cstr("", bundle_id_out, bundle_cap);
        copy_cstr("", signing_id_out, signing_cap);
        copy_cstr("", team_id_out, team_cap);
        copy_cstr("", cdhash_out, cdhash_cap);
        if (flags_out) {
            *flags_out = 0;
        }
        copy_cstr("", err_buf, err_cap);

        if (!app_path_utf8 || app_path_utf8[0] == '\0') {
            copy_cstr("application path is empty", err_buf, err_cap);
            return -1;
        }
        if (!expected_policy_req_utf8 || expected_policy_req_utf8[0] == '\0') {
            copy_cstr("expected signing policy requirement is empty", err_buf, err_cap);
            return -1;
        }

        NSString *pathStr = [NSString stringWithUTF8String:app_path_utf8];
        if (!pathStr) {
            copy_cstr("application path is not valid UTF-8", err_buf, err_cap);
            return -1;
        }
        NSString *policyNs = [NSString stringWithUTF8String:expected_policy_req_utf8];
        if (!policyNs) {
            copy_cstr("expected signing policy requirement is not valid UTF-8", err_buf, err_cap);
            return -1;
        }

        SecRequirementRef policyReq = NULL;
        OSStatus st = SecRequirementCreateWithString((__bridge CFStringRef)policyNs, kSecCSDefaultFlags, &policyReq);
        if (st != errSecSuccess || !policyReq) {
            if (policyReq) {
                CFRelease(policyReq);
            }
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed for policy (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        NSURL *url = [NSURL fileURLWithPath:pathStr];
        SecStaticCodeRef staticCode = NULL;
        st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticCode);
        if (st != errSecSuccess || !staticCode) {
            if (staticCode) {
                CFRelease(staticCode);
            }
            CFRelease(policyReq);
            copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        // Enforce BOTH full static code-signature integrity AND the product's expected policy requirement.
        st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, policyReq);
        CFRelease(policyReq);
        if (st != errSecSuccess) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"application bundle failed signature or product policy verification (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        SecRequirementRef req = NULL;
        st = SecCodeCopyDesignatedRequirement(staticCode, kSecCSDefaultFlags, &req);
        if (st != errSecSuccess || !req) {
            if (req) {
                CFRelease(req);
            }
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyDesignatedRequirement failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        CFStringRef reqStr = NULL;
        st = SecRequirementCopyString(req, kSecCSDefaultFlags, &reqStr);
        CFRelease(req);
        if (st != errSecSuccess || !reqStr) {
            if (reqStr) {
                CFRelease(reqStr);
            }
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCopyString failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }
        copy_nsstring((__bridge NSString *)reqStr, req_out, req_cap);
        CFRelease(reqStr);

        CFDictionaryRef signingInfo = NULL;
        st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &signingInfo);
        if (st != errSecSuccess || !signingInfo) {
            if (signingInfo) {
                CFRelease(signingInfo);
            }
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopySigningInformation failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        extract_signing_info_fields(
            signingInfo,
            bundle_id_out,
            bundle_cap,
            signing_id_out,
            signing_cap,
            team_id_out,
            team_cap,
            cdhash_out,
            cdhash_cap,
            flags_out,
            1
        );
        CFRelease(signingInfo);
        CFRelease(staticCode);
        return 0;
    }
}

// Dynamically inspect a running process PID via Security.framework (Q22, P0-B):
// - Verifies both the running process's dynamic code signature (`SecCodeCheckValidity(..., NULL)`)
//   and its underlying on-disk static code (`SecStaticCodeCheckValidity(..., NULL)`).
// - Checks whether the running process satisfies `paired_req_utf8` (if provided).
// - Extracts its verified `bundle_id` (strictly from sealed Info.plist), `signing_id`, `team_id`,
//   `cdhash`, and `flags` (e.g. ad-hoc flag).
//
// Returns 0 when inspection completed (check `*valid_out` and `*matches_req_out`), or non-zero if
// the guest code object could not be obtained (e.g. unsigned or exited process).
int32_t patmat_sec_inspect_pid(
    int32_t pid,
    const char *paired_req_utf8,
    int32_t *valid_out,
    int32_t *matches_req_out,
    int32_t *apple_dev_id_out,
    char *bundle_id_out,
    size_t bundle_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    char *cdhash_out,
    size_t cdhash_cap,
    uint32_t *flags_out,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        if (valid_out) {
            *valid_out = 0;
        }
        if (matches_req_out) {
            *matches_req_out = 0;
        }
        if (apple_dev_id_out) {
            *apple_dev_id_out = 0;
        }
        copy_cstr("", bundle_id_out, bundle_cap);
        copy_cstr("", signing_id_out, signing_cap);
        copy_cstr("", team_id_out, team_cap);
        copy_cstr("", cdhash_out, cdhash_cap);
        if (flags_out) {
            *flags_out = 0;
        }
        copy_cstr("", err_buf, err_cap);

        if (pid <= 0) {
            copy_cstr("invalid pid", err_buf, err_cap);
            return -1;
        }

        NSDictionary *attrs = @{ (__bridge NSString *)kSecGuestAttributePid: @(pid) };
        SecCodeRef guest = NULL;
        OSStatus st = SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs, kSecCSDefaultFlags, &guest);
        if (st != errSecSuccess || !guest) {
            if (guest) {
                CFRelease(guest);
            }
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyGuestWithAttributes failed for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        // 1. Validate the running process's own dynamic code signature.
        OSStatus validSt = SecCodeCheckValidity(guest, kSecCSDefaultFlags, NULL);

        // 2. Obtain and statically verify the guest's on-disk code object as well.
        SecStaticCodeRef staticGuest = NULL;
        OSStatus staticSt = SecCodeCopyStaticCode(guest, kSecCSDefaultFlags, &staticGuest);
        OSStatus staticValidSt = errSecCSUnsigned;
        if (staticSt == errSecSuccess && staticGuest) {
            staticValidSt = SecStaticCodeCheckValidity(staticGuest, kSecCSDefaultFlags, NULL);
        }

        if (validSt == errSecSuccess && staticValidSt == errSecSuccess && valid_out) {
            *valid_out = 1;
        }

        // 3. Cryptographically check Apple Generic Developer ID anchor + OIDs.
        if (validSt == errSecSuccess && staticValidSt == errSecSuccess && apple_dev_id_out) {
            SecRequirementRef devIdReq = NULL;
            CFStringRef devIdStr = CFSTR(
                "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */"
            );
            if (SecRequirementCreateWithString(devIdStr, kSecCSDefaultFlags, &devIdReq) == errSecSuccess && devIdReq) {
                if (SecCodeCheckValidity(guest, kSecCSDefaultFlags, devIdReq) == errSecSuccess
                    && SecStaticCodeCheckValidity(staticGuest, kSecCSDefaultFlags, devIdReq) == errSecSuccess) {
                    *apple_dev_id_out = 1;
                }
                CFRelease(devIdReq);
            } else if (devIdReq) {
                CFRelease(devIdReq);
            }
        }

        // 4. Check against the paired designated requirement (when supplied and own signature is valid).
        if (validSt == errSecSuccess && staticValidSt == errSecSuccess && paired_req_utf8 && paired_req_utf8[0] != '\0') {
            NSString *reqNs = [NSString stringWithUTF8String:paired_req_utf8];
            if (reqNs) {
                SecRequirementRef req = NULL;
                if (SecRequirementCreateWithString((__bridge CFStringRef)reqNs, kSecCSDefaultFlags, &req) == errSecSuccess && req) {
                    if (SecCodeCheckValidity(guest, kSecCSDefaultFlags, req) == errSecSuccess && matches_req_out) {
                        *matches_req_out = 1;
                    }
                    CFRelease(req);
                } else if (req) {
                    CFRelease(req);
                }
            }
        }

        // 5. Extract signing metadata from the guest's static code representation.
        if (staticGuest) {
            CFDictionaryRef signingInfo = NULL;
            if (SecCodeCopySigningInformation(staticGuest, kSecCSSigningInformation, &signingInfo) == errSecSuccess && signingInfo) {
                extract_signing_info_fields(
                    signingInfo,
                    bundle_id_out,
                    bundle_cap,
                    signing_id_out,
                    signing_cap,
                    team_id_out,
                    team_cap,
                    cdhash_out,
                    cdhash_cap,
                    flags_out,
                    0
                );
                CFRelease(signingInfo);
            } else if (signingInfo) {
                CFRelease(signingInfo);
            }
            CFRelease(staticGuest);
        }

        CFRelease(guest);
        return 0;
    }
}

// Verify an on-disk code object (enclosing `.app` bundle OR bare Mach-O executable) with strict
// Apple Developer ID static validation and extract its sealed `CFBundleIdentifier` (when bound),
// `signing_id`, `team_id`, `cdhash`, and signing flags. Never aliases `signing_id` as `bundle_id`.
// Returns 0 on full success, non-zero OSStatus on failure.
static int32_t verify_static_code_dev_id(
    const char *path_utf8,
    const char *kind_label,
    char *bundle_id_out,
    size_t bundle_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    char *cdhash_out,
    size_t cdhash_cap,
    uint32_t *flags_out,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", bundle_id_out, bundle_cap);
        copy_cstr("", signing_id_out, signing_cap);
        copy_cstr("", team_id_out, team_cap);
        copy_cstr("", cdhash_out, cdhash_cap);
        if (flags_out) {
            *flags_out = 0;
        }
        copy_cstr("", err_buf, err_cap);

        if (!path_utf8 || path_utf8[0] == '\0') {
            copy_cstr("code path is empty", err_buf, err_cap);
            return -1;
        }

        NSString *pathStr = [NSString stringWithUTF8String:path_utf8];
        if (!pathStr) {
            copy_cstr("code path is not valid UTF-8", err_buf, err_cap);
            return -1;
        }

        SecRequirementRef devIdReq = NULL;
        CFStringRef devIdStr = CFSTR(
            "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */"
        );
        OSStatus st = SecRequirementCreateWithString(devIdStr, kSecCSDefaultFlags, &devIdReq);
        if (st != errSecSuccess || !devIdReq) {
            if (devIdReq) {
                CFRelease(devIdReq);
            }
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        NSURL *url = [NSURL fileURLWithPath:pathStr];
        SecStaticCodeRef staticCode = NULL;
        st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticCode);
        if (st != errSecSuccess || !staticCode) {
            if (staticCode) {
                CFRelease(staticCode);
            }
            CFRelease(devIdReq);
            copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, devIdReq);
        CFRelease(devIdReq);
        if (st != errSecSuccess) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"%s failed static Developer ID validation (OSStatus %d)", kind_label, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        CFDictionaryRef signingInfo = NULL;
        st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &signingInfo);
        if (st != errSecSuccess || !signingInfo) {
            if (signingInfo) {
                CFRelease(signingInfo);
            }
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopySigningInformation failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        extract_signing_info_fields(
            signingInfo,
            bundle_id_out,
            bundle_cap,
            signing_id_out,
            signing_cap,
            team_id_out,
            team_cap,
            cdhash_out,
            cdhash_cap,
            flags_out,
            0
        );
        CFRelease(signingInfo);
        CFRelease(staticCode);
        return 0;
    }
}

// Verify an enclosing on-disk `.app` bundle with strict Apple Developer ID static validation and
// extract its sealed `CFBundleIdentifier`, `signing_id`, `team_id`, `cdhash`, and signing flags.
// Returns 0 on full success, non-zero OSStatus on failure.
int32_t patmat_sec_verify_static_bundle(
    const char *bundle_path_utf8,
    char *bundle_id_out,
    size_t bundle_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    char *cdhash_out,
    size_t cdhash_cap,
    uint32_t *flags_out,
    char *err_buf,
    size_t err_cap
) {
    return verify_static_code_dev_id(
        bundle_path_utf8,
        "nested bundle",
        bundle_id_out,
        bundle_cap,
        signing_id_out,
        signing_cap,
        team_id_out,
        team_cap,
        cdhash_out,
        cdhash_cap,
        flags_out,
        err_buf,
        err_cap
    );
}

// Verify a bare on-disk Mach-O executable (e.g. `Contents/Helpers/disclaimer` or
// `Contents/Resources/bin/language_server`) with strict Apple Developer ID static validation
// without requiring `CFBundleIdentifier` or aliasing `signing_id` as `bundle_id`.
// Returns 0 on full success, non-zero OSStatus on failure.
int32_t patmat_sec_verify_static_executable(
    const char *exe_path_utf8,
    char *bundle_id_out,
    size_t bundle_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    char *cdhash_out,
    size_t cdhash_cap,
    uint32_t *flags_out,
    char *err_buf,
    size_t err_cap
) {
    return verify_static_code_dev_id(
        exe_path_utf8,
        "bare executable",
        bundle_id_out,
        bundle_cap,
        signing_id_out,
        signing_cap,
        team_id_out,
        team_cap,
        cdhash_out,
        cdhash_cap,
        flags_out,
        err_buf,
        err_cap
    );
}

// Statically verify an on-disk Mach-O executable (including linker-signed ad-hoc or Developer ID
// binaries such as `patmat-rs`) and extract its hex CDHash (`kSecCodeInfoUnique`).
// Fails closed if unsigned, tampered, or missing a CDHash. Returns 0 on success.
int32_t patmat_sec_static_executable_cdhash(
    const char *exe_path_utf8,
    char *cdhash_out,
    size_t cdhash_cap,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", cdhash_out, cdhash_cap);
        copy_cstr("", err_buf, err_cap);

        if (!exe_path_utf8 || exe_path_utf8[0] == '\0') {
            copy_cstr("executable path is empty", err_buf, err_cap);
            return -1;
        }
        NSString *pathStr = [NSString stringWithUTF8String:exe_path_utf8];
        if (!pathStr) {
            copy_cstr("executable path is not valid UTF-8", err_buf, err_cap);
            return -1;
        }

        NSURL *url = [NSURL fileURLWithPath:pathStr];
        SecStaticCodeRef staticCode = NULL;
        OSStatus st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticCode);
        if (st != errSecSuccess || !staticCode) {
            if (staticCode) {
                CFRelease(staticCode);
            }
            copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, NULL);
        if (st != errSecSuccess) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"executable failed static code signature validation (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        CFDictionaryRef signingInfo = NULL;
        st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &signingInfo);
        CFRelease(staticCode);
        if (st != errSecSuccess || !signingInfo) {
            if (signingInfo) {
                CFRelease(signingInfo);
            }
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopySigningInformation failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        char cdhash_tmp[128] = {0};
        extract_signing_info_fields(
            signingInfo,
            NULL,
            0,
            NULL,
            0,
            NULL,
            0,
            cdhash_tmp,
            sizeof(cdhash_tmp),
            NULL,
            0
        );
        CFRelease(signingInfo);

        if (cdhash_tmp[0] == '\0') {
            copy_cstr("executable signature is missing unique cdhash", err_buf, err_cap);
            return -1;
        }
        copy_cstr(cdhash_tmp, cdhash_out, cdhash_cap);
        return 0;
    }
}

static int32_t check_static_code_matches_cdhash(
    SecStaticCodeRef staticCode,
    SecRequirementRef liveReq,
    const char *live_cdhash
) {
    if (!staticCode || !liveReq || !live_cdhash || live_cdhash[0] == '\0') {
        return -1;
    }
    OSStatus st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, liveReq);
    if (st != errSecSuccess) {
        return fail_osstatus(st);
    }
    CFDictionaryRef diskInfo = NULL;
    st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &diskInfo);
    if (st != errSecSuccess || !diskInfo) {
        if (diskInfo) {
            CFRelease(diskInfo);
        }
        return fail_osstatus(st);
    }
    char disk_cdhash[128] = {0};
    extract_signing_info_fields(
        diskInfo,
        NULL,
        0,
        NULL,
        0,
        NULL,
        0,
        disk_cdhash,
        sizeof(disk_cdhash),
        NULL,
        0
    );
    CFRelease(diskInfo);
    if (disk_cdhash[0] == '\0' || strcmp(disk_cdhash, live_cdhash) != 0) {
        return -1;
    }
    return 0;
}

static int32_t verify_on_disk_executable_matches_cdhash(
    const char *canonical_exe_utf8,
    NSURL *url,
    SecRequirementRef liveReq,
    const char *live_cdhash,
    char *err_buf,
    size_t err_cap
) {
    SecStaticCodeRef staticDisk = NULL;
    OSStatus st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticDisk);
    if (st != errSecSuccess || !staticDisk) {
        if (staticDisk) {
            CFRelease(staticDisk);
        }
        copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed for canonical executable (OSStatus %d)", (int)st], err_buf, err_cap);
        return fail_osstatus(st);
    }

    int32_t directRc = check_static_code_matches_cdhash(staticDisk, liveReq, live_cdhash);
    CFRelease(staticDisk);
    if (directRc == 0) {
        return 0;
    }

    // Universal Mach-O binaries (e.g. x86_64 + arm64e + arm64e.x1) have distinct per-slice
    // CDHashes; inspect each slice at its explicit universal file offset on the same file.
    int fd = open(canonical_exe_utf8, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0) {
        struct stat st_buf;
        if (fstat(fd, &st_buf) == 0 && S_ISREG(st_buf.st_mode) && st_buf.st_size > 0) {
            uint64_t file_size = (uint64_t)st_buf.st_size;
            struct fat_header hdr;
            ssize_t nread = read(fd, &hdr, sizeof(hdr));
            if (nread == (ssize_t)sizeof(hdr)) {
                uint32_t magic = OSSwapBigToHostInt32(hdr.magic);
                uint32_t nfat = OSSwapBigToHostInt32(hdr.nfat_arch);
                if ((magic == FAT_MAGIC || magic == FAT_MAGIC_64) && nfat > 0 && nfat <= 16) {
                    for (uint32_t i = 0; i < nfat; i++) {
                        uint64_t slice_offset = 0;
                        if (magic == FAT_MAGIC) {
                            struct fat_arch arch;
                            if (read(fd, &arch, sizeof(arch)) != (ssize_t)sizeof(arch)) {
                                break;
                            }
                            slice_offset = (uint64_t)OSSwapBigToHostInt32(arch.offset);
                        } else {
                            struct fat_arch_64 arch64;
                            if (read(fd, &arch64, sizeof(arch64)) != (ssize_t)sizeof(arch64)) {
                                break;
                            }
                            slice_offset = OSSwapBigToHostInt64(arch64.offset);
                        }
                        if (slice_offset == 0
                            || slice_offset >= file_size
                            || slice_offset > (uint64_t)INT64_MAX) {
                            continue;
                        }
                        NSDictionary *sliceAttrs = @{
                            (__bridge NSString *)kSecCodeAttributeUniversalFileOffset: @(slice_offset)
                        };
                        SecStaticCodeRef sliceCode = NULL;
                        OSStatus sliceSt = SecStaticCodeCreateWithPathAndAttributes(
                            (__bridge CFURLRef)url,
                            kSecCSDefaultFlags,
                            (__bridge CFDictionaryRef)sliceAttrs,
                            &sliceCode
                        );
                        if (sliceSt == errSecSuccess && sliceCode) {
                            int32_t sliceRc = check_static_code_matches_cdhash(sliceCode, liveReq, live_cdhash);
                            CFRelease(sliceCode);
                            if (sliceRc == 0) {
                                close(fd);
                                return 0;
                            }
                        } else if (sliceCode) {
                            CFRelease(sliceCode);
                        }
                    }
                }
            }
        }
        close(fd);
    }

    copy_nsstring([NSString stringWithFormat:@"on-disk executable does not match live process cdhash (OSStatus %d)", (int)directRc], err_buf, err_cap);
    return directRc;
}

// Dynamically verify a live running process's code identity (self or IPC peer) via
// Security.framework and confirm its live CDHash matches BOTH its own dynamic SecCode object
// AND the on-disk Mach-O at `canonical_exe_utf8` (and `expected_cdhash_utf8` when supplied).
// Rejects unsigned, tampered, replaced-on-disk, or swapped-identity binaries (F4).
// Returns 0 on full match, non-zero on failure.
int32_t patmat_sec_inspect_live_code(
    int32_t pid,
    const char *canonical_exe_utf8,
    const char *expected_cdhash_utf8,
    char *cdhash_out,
    size_t cdhash_cap,
    char *signing_id_out,
    size_t signing_cap,
    char *team_id_out,
    size_t team_cap,
    uint32_t *flags_out,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        copy_cstr("", cdhash_out, cdhash_cap);
        copy_cstr("", signing_id_out, signing_cap);
        copy_cstr("", team_id_out, team_cap);
        if (flags_out) {
            *flags_out = 0;
        }
        copy_cstr("", err_buf, err_cap);

        if (pid <= 0) {
            copy_cstr("invalid pid", err_buf, err_cap);
            return -1;
        }
        if (!canonical_exe_utf8 || canonical_exe_utf8[0] == '\0') {
            copy_cstr("canonical executable path is empty", err_buf, err_cap);
            return -1;
        }
        NSString *pathStr = [NSString stringWithUTF8String:canonical_exe_utf8];
        if (!pathStr) {
            copy_cstr("canonical executable path is not valid UTF-8", err_buf, err_cap);
            return -1;
        }

        SecCodeRef guest = NULL;
        OSStatus st = errSecSuccess;
        if (pid == (int32_t)getpid()) {
            st = SecCodeCopySelf(kSecCSDefaultFlags, &guest);
        } else {
            NSDictionary *attrs = @{ (__bridge NSString *)kSecGuestAttributePid: @(pid) };
            st = SecCodeCopyGuestWithAttributes(NULL, (__bridge CFDictionaryRef)attrs, kSecCSDefaultFlags, &guest);
        }
        if (st != errSecSuccess || !guest) {
            if (guest) {
                CFRelease(guest);
            }
            copy_nsstring([NSString stringWithFormat:@"failed to inspect live SecCode for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        st = SecCodeCheckValidity(guest, kSecCSDefaultFlags, NULL);
        if (st != errSecSuccess) {
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"live process pid %d failed dynamic code signature validation (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        SecStaticCodeRef staticGuest = NULL;
        st = SecCodeCopyStaticCode(guest, kSecCSDefaultFlags, &staticGuest);
        if (st != errSecSuccess || !staticGuest) {
            if (staticGuest) {
                CFRelease(staticGuest);
            }
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyStaticCode failed for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        st = SecStaticCodeCheckValidity(staticGuest, kSecCSDefaultFlags, NULL);
        if (st != errSecSuccess) {
            CFRelease(staticGuest);
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"backing static code for pid %d failed validation (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        // Cross-check Security.framework's backing path against the canonical executable path.
        CFURLRef guestPathUrl = NULL;
        st = SecCodeCopyPath(staticGuest, kSecCSDefaultFlags, &guestPathUrl);
        if (st != errSecSuccess || !guestPathUrl) {
            if (guestPathUrl) {
                CFRelease(guestPathUrl);
            }
            CFRelease(staticGuest);
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyPath failed for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }
        NSString *guestPathStr = [(__bridge NSURL *)guestPathUrl path];
        CFRelease(guestPathUrl);
        char resolved_guest_path[PATH_MAX] = {0};
        if (!guestPathStr || ![guestPathStr UTF8String]
            || realpath([guestPathStr UTF8String], resolved_guest_path) == NULL
            || strcmp(resolved_guest_path, canonical_exe_utf8) != 0) {
            CFRelease(staticGuest);
            CFRelease(guest);
            copy_cstr("live process backing executable path does not match canonical executable path", err_buf, err_cap);
            return -1;
        }

        CFDictionaryRef liveInfo = NULL;
        st = SecCodeCopySigningInformation(staticGuest, kSecCSSigningInformation, &liveInfo);
        CFRelease(staticGuest);
        if (st != errSecSuccess || !liveInfo) {
            if (liveInfo) {
                CFRelease(liveInfo);
            }
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopySigningInformation failed for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        char live_cdhash[128] = {0};
        extract_signing_info_fields(
            liveInfo,
            NULL,
            0,
            signing_id_out,
            signing_cap,
            team_id_out,
            team_cap,
            live_cdhash,
            sizeof(live_cdhash),
            flags_out,
            0
        );
        CFRelease(liveInfo);

        if (live_cdhash[0] == '\0') {
            CFRelease(guest);
            copy_cstr("live process code signature is missing unique cdhash", err_buf, err_cap);
            return -1;
        }

        // Cryptographically bind live guest and on-disk canonical executable to the exact CDHash.
        NSString *liveReqNs = [NSString stringWithFormat:@"cdhash H\"%s\"", live_cdhash];
        SecRequirementRef liveReq = NULL;
        st = SecRequirementCreateWithString((__bridge CFStringRef)liveReqNs, kSecCSDefaultFlags, &liveReq);
        if (st != errSecSuccess || !liveReq) {
            if (liveReq) {
                CFRelease(liveReq);
            }
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed for cdhash (OSStatus %d)", (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        st = SecCodeCheckValidity(guest, kSecCSDefaultFlags, liveReq);
        if (st != errSecSuccess) {
            CFRelease(liveReq);
            CFRelease(guest);
            copy_nsstring([NSString stringWithFormat:@"live process pid %d failed dynamic cdhash check (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return fail_osstatus(st);
        }

        NSURL *url = [NSURL fileURLWithPath:pathStr];
        int32_t diskRc = verify_on_disk_executable_matches_cdhash(
            canonical_exe_utf8,
            url,
            liveReq,
            live_cdhash,
            err_buf,
            err_cap
        );
        CFRelease(liveReq);
        if (diskRc != 0) {
            CFRelease(guest);
            return diskRc;
        }

        if (expected_cdhash_utf8 && expected_cdhash_utf8[0] != '\0') {
            if (strcmp(live_cdhash, expected_cdhash_utf8) != 0) {
                CFRelease(guest);
                copy_cstr("live process cdhash does not match trusted daemon cdhash", err_buf, err_cap);
                return -1;
            }
            NSString *expReqNs = [NSString stringWithFormat:@"cdhash H\"%s\"", expected_cdhash_utf8];
            SecRequirementRef expReq = NULL;
            st = SecRequirementCreateWithString((__bridge CFStringRef)expReqNs, kSecCSDefaultFlags, &expReq);
            if (st != errSecSuccess || !expReq) {
                if (expReq) {
                    CFRelease(expReq);
                }
                CFRelease(guest);
                copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed for expected cdhash (OSStatus %d)", (int)st], err_buf, err_cap);
                return fail_osstatus(st);
            }
            st = SecCodeCheckValidity(guest, kSecCSDefaultFlags, expReq);
            CFRelease(expReq);
            if (st != errSecSuccess) {
                CFRelease(guest);
                copy_nsstring([NSString stringWithFormat:@"live process failed expected cdhash validation (OSStatus %d)", (int)st], err_buf, err_cap);
                return fail_osstatus(st);
            }
        }

        CFRelease(guest);
        copy_cstr(live_cdhash, cdhash_out, cdhash_cap);
        return 0;
    }
}

// Read bounded argv for a running process PID via Darwin `KERN_PROCARGS2`, strictly parsed by
// `argc`. Stops immediately after `argc` arguments and NEVER inspects or returns the environment
// block. Caller must re-verify process start_time/ppid before and after this call and must NEVER
// log or persist the returned argv bytes.
//
// Writes NUL-terminated argv strings sequentially into `out_buf` (capacity `out_cap`), setting
// `*out_len` to total bytes written and `*out_argc` to argument count.
// Returns 0 on success, non-zero on error/truncation/invalid layout.
int32_t patmat_proc_read_argv(
    int32_t pid,
    char *out_buf,
    size_t out_cap,
    size_t *out_len,
    uint32_t *out_argc
) {
    static const size_t kMaxProcArgsBytes = 1024 * 1024;
    static const int32_t kMaxProcArgc = 1024;

    if (out_len) {
        *out_len = 0;
    }
    if (out_argc) {
        *out_argc = 0;
    }
    if (pid <= 0 || !out_buf || out_cap == 0 || !out_len || !out_argc) {
        return -1;
    }

    int mib[3] = { CTL_KERN, KERN_PROCARGS2, (int)pid };
    size_t needed = 0;
    if (sysctl(mib, 3, NULL, &needed, NULL, 0) != 0 || needed < sizeof(int32_t)) {
        return -1;
    }

    size_t raw_cap = needed;
    if (raw_cap < kMaxProcArgsBytes) {
        size_t headroom = kMaxProcArgsBytes - raw_cap;
        raw_cap += (headroom < 4096) ? headroom : 4096;
    } else {
        raw_cap = kMaxProcArgsBytes;
    }

    uint8_t *raw = (uint8_t *)malloc(raw_cap);
    if (!raw) {
        return -1;
    }

    size_t actual = raw_cap;
    int rc = sysctl(mib, 3, raw, &actual, NULL, 0);
    if (rc != 0 || actual < sizeof(int32_t)) {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }

    int32_t argc_val = 0;
    memcpy(&argc_val, raw, sizeof(int32_t));
    if (argc_val <= 0 || argc_val > kMaxProcArgc) {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }

    // Skip exec_path string and exact XNU 64-bit pointer-alignment padding before argv[0].
    size_t pos = sizeof(int32_t);
    while (pos < actual && raw[pos] != '\0') {
        pos++;
    }
    if (pos >= actual) {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }
    size_t exec_len = pos - sizeof(int32_t);
    if (exec_len == 0 || exec_len > SIZE_MAX - sizeof(void *)) {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }
    size_t aligned_off = (exec_len + sizeof(void *)) & ~(sizeof(void *) - 1);
    if (aligned_off > SIZE_MAX - sizeof(int32_t)) {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }
    size_t argv0_pos = sizeof(int32_t) + aligned_off;
    if (argv0_pos >= actual) {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }
    for (size_t k = pos; k < argv0_pos; k++) {
        if (raw[k] != '\0') {
            memset_s(raw, raw_cap, 0, raw_cap);
            free(raw);
            return -1;
        }
    }
    // Fail closed if argv[0] is empty so envp can NEVER shift into argv.
    if (raw[argv0_pos] == '\0') {
        memset_s(raw, raw_cap, 0, raw_cap);
        free(raw);
        return -1;
    }
    pos = argv0_pos;

    // Parse strictly `argc_val` NUL-terminated argv strings; never touch envp.
    size_t out_pos = 0;
    for (int32_t i = 0; i < argc_val; i++) {
        if (pos >= actual) {
            memset_s(raw, raw_cap, 0, raw_cap);
            free(raw);
            memset_s(out_buf, out_cap, 0, out_cap);
            return -1;
        }
        size_t start = pos;
        while (pos < actual && raw[pos] != '\0') {
            pos++;
        }
        if (pos >= actual) {
            memset_s(raw, raw_cap, 0, raw_cap);
            free(raw);
            memset_s(out_buf, out_cap, 0, out_cap);
            return -1;
        }
        size_t arg_len = pos - start;
        if (arg_len + 1 > out_cap - out_pos) {
            memset_s(raw, raw_cap, 0, raw_cap);
            free(raw);
            memset_s(out_buf, out_cap, 0, out_cap);
            return -1;
        }
        if (arg_len > 0) {
            memcpy(out_buf + out_pos, raw + start, arg_len);
        }
        out_buf[out_pos + arg_len] = '\0';
        out_pos += arg_len + 1;
        pos++; // Advance strictly one NUL byte (preserve empty argv entries).
    }

    memset_s(raw, raw_cap, 0, raw_cap);
    free(raw);
    *out_len = out_pos;
    *out_argc = (uint32_t)argc_val;
    return 0;
}
