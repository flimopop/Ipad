#import <Foundation/Foundation.h>
#import "krw.h"

NS_ASSUME_NONNULL_BEGIN

/// Static offsets for iPad14,5 / iPad14,6 on iPadOS 27.0.1 (24A446), derived
/// from the exact shared kernelcache. Every offset below is validated against
/// live memory before a write is issued; a mismatch leaves kernel state untouched.
FOUNDATION_EXPORT BOOL KRWIPad14RootProfileMatches(void);

/// Raises the current process to root (uid/euid/gid 0) by editing its own
/// credential through the open KRW session. Per-boot only; no persistence.
/// Returns KRWStatusOK when geteuid() == 0 afterwards.
FOUNDATION_EXPORT int KRWIPad145EscalateToRoot(krw_log_block_t _Nullable logger);

NS_ASSUME_NONNULL_END
