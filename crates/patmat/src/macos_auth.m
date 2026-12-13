// macOS LocalAuthentication (Q21) and Security.framework dynamic/static code validation (Q22, P0-A, P0-B).
// Compiled only on target_os = "macos" by build.rs using ARC with `-Wall -Wextra -Werror`.

#define __STDC_WANT_LIB_EXT1__ 1
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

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
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed for policy (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        NSURL *url = [NSURL fileURLWithPath:pathStr];
        SecStaticCodeRef staticCode = NULL;
        st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticCode);
        if (st != errSecSuccess || !staticCode) {
            CFRelease(policyReq);
            copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        // Enforce BOTH full static code-signature integrity AND the product's expected policy requirement.
        st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, policyReq);
        CFRelease(policyReq);
        if (st != errSecSuccess) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"application bundle failed signature or product policy verification (OSStatus %d)", (int)st], err_buf, err_cap);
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
        st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &signingInfo);
        if (st != errSecSuccess || !signingInfo) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopySigningInformation failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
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
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopyGuestWithAttributes failed for pid %d (OSStatus %d)", (int)pid, (int)st], err_buf, err_cap);
            return (int32_t)st;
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
            copy_nsstring([NSString stringWithFormat:@"SecRequirementCreateWithString failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        NSURL *url = [NSURL fileURLWithPath:pathStr];
        SecStaticCodeRef staticCode = NULL;
        st = SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &staticCode);
        if (st != errSecSuccess || !staticCode) {
            CFRelease(devIdReq);
            copy_nsstring([NSString stringWithFormat:@"SecStaticCodeCreateWithPath failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        st = SecStaticCodeCheckValidity(staticCode, kSecCSDefaultFlags, devIdReq);
        CFRelease(devIdReq);
        if (st != errSecSuccess) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"%s failed static Developer ID validation (OSStatus %d)", kind_label, (int)st], err_buf, err_cap);
            return (int32_t)st;
        }

        CFDictionaryRef signingInfo = NULL;
        st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &signingInfo);
        if (st != errSecSuccess || !signingInfo) {
            CFRelease(staticCode);
            copy_nsstring([NSString stringWithFormat:@"SecCodeCopySigningInformation failed (OSStatus %d)", (int)st], err_buf, err_cap);
            return (int32_t)st;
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
