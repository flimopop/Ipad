// Legacy TweakCore/RemoteCall buffer helpers for the redirected (socket
// carrier) Terminus core. The published primitive is a byte-range read/write
// over a persistent socket; these entry points map the older ANE-era API onto
// it with readback verification.

#import "krw_internal.h"
#import "krw_api_internal.h"

#import <string.h>

static int KRWLegacyVerify64(uint64_t kaddr, uint64_t expected,
                             NSString *operation) {
    uint64_t back = 0;
    int status = krw_kreadbuf(kaddr, &back, sizeof(back));
    if (status != KRWStatusOK) return status;
    if (back != expected) {
        return KRWAPISetError(KRWStatusVerificationFailed,
            [NSString stringWithFormat:@"%@ verify failed at 0x%llx: "
                @"wrote 0x%llx read 0x%llx", operation, kaddr, expected, back]);
    }
    return KRWStatusOK;
}

int krw_kread_bulk_session_begin(void) {
    // The redirected core keeps the socket carrier active for every call;
    // there is no temporary ANE read session to open.
    return krw_is_ready() ? KRWStatusOK : KRWStatusNotReady;
}

int krw_kread_bulk_session_end(void) {
    return KRWStatusOK;
}

BOOL krw_bulk_session_active(void) {
    return NO;
}

int krw_kzero64(uint64_t kaddr) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        if (kaddr & 7) {
            return KRWAPISetError(KRWStatusInvalidArgument,
                @"zero64 requires an aligned qword target");
        }
        uint64_t zero = 0;
        int status = krw_kwritebuf(kaddr, &zero, sizeof(zero));
        if (status != KRWStatusOK) return status;
        return KRWLegacyVerify64(kaddr, zero, @"zero64");
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_exact(uint64_t kaddr, uint64_t value) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        if (kaddr & 7) {
            return KRWAPISetError(KRWStatusInvalidArgument,
                @"exact write requires an aligned qword target");
        }
        int status = krw_kwritebuf(kaddr, &value, sizeof(value));
        if (status != KRWStatusOK) return status;
        return KRWLegacyVerify64(kaddr, value, @"write64_exact");
    } @finally {
        [lock unlock];
    }
}

int krw_kwrite64_observed(uint64_t kaddr, uint64_t value) {
    return krw_kwrite64_exact(kaddr, value);
}

int krw_kmax64(uint64_t kaddr, uint64_t value) {
    NSRecursiveLock *lock = KRWAPILock();
    [lock lock];
    @try {
        if (kaddr & 7) {
            return KRWAPISetError(KRWStatusInvalidArgument,
                @"max64 requires an aligned qword target");
        }
        uint64_t current = 0;
        int status = krw_kreadbuf(kaddr, &current, sizeof(current));
        if (status != KRWStatusOK) return status;
        if (current >= value) return KRWStatusOK;
        status = krw_kwritebuf(kaddr, &value, sizeof(value));
        if (status != KRWStatusOK) return status;
        return KRWLegacyVerify64(kaddr, value, @"max64");
    } @finally {
        [lock unlock];
    }
}

int krw_transport_quiesce(uint32_t timeout_ms) {
    (void)timeout_ms;
    // No ANE work is pending once the socket carrier owns the primitive.
    return KRWStatusOK;
}
