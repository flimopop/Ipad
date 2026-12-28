#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^krw_log_block_t)(NSString *line);

typedef NS_ENUM(NSInteger, KRWStatus) {
    KRWStatusOK = 0,
    KRWStatusSlideStaged = 1,
    KRWStatusNotReady = -1,
    KRWStatusInvalidArgument = -2,
    KRWStatusOutOfRange = -3,
    KRWStatusPrimitiveFailed = -4,
    KRWStatusVerificationFailed = -5,
};

typedef NS_OPTIONS(uint64_t, KRWCapabilities) {
    KRWCapabilityBootKCRead = 1ULL << 0,
    KRWCapabilityBootKCWrite = 1ULL << 1,
    KRWCapabilityUnalignedBufferIO = 1ULL << 2,
    KRWCapabilityExactRelayRestore = 1ULL << 3,
    KRWCapabilityTransientZeroWrite = 1ULL << 4,
    KRWCapabilityArbitraryMappedRead = 1ULL << 5,
    KRWCapabilityArbitraryMappedWrite = 1ULL << 6,
    KRWCapabilityCrossQwordIO = 1ULL << 7,
    KRWCapabilityCrossPageIO = 1ULL << 8,
    KRWCapabilityNeighborPreserving = 1ULL << 9,
    KRWCapabilityNoTargetZero = 1ULL << 10,
    KRWCapabilityPersistentLifecycle = 1ULL << 11,
};

/// Runtime kernel addresses for the active session. Both values are measured
/// in bytes. `kernelBase` is the loaded Mach-O header address and
/// `kernelSlide` is the amount added to an unslid kernelcache address.
/// The remaining fields are the legacy buffer-API inventory kept for the
/// TweakCore compatibility layer; the socket carrier reports a full and
/// persistent arbitrary-mapped read/write carrier.
typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
    uint64_t readableBase;
    uint64_t readableSize;
    uint64_t capabilities;
    size_t primitiveReadSize;
    size_t sourceGuardSize;
    size_t bulkReadWindowSize;
    uint64_t reversibleScratchBase;
    size_t reversibleScratchSize;
} KRWInfo;

/// Initializes one process-wide kernel read/write session. Terminus selects
/// the usable carrier from the running kernel and ANE. A successful return
/// guarantees that both buffer functions below are available. Calls are
/// serialized, so callers can use the API from different threads. A repeated
/// call returns success when the existing session is ready. After a setup
/// failure, the next call finishes any incomplete cleanup before it retries.
FOUNDATION_EXPORT int krw_init(krw_log_block_t _Nullable logger);

/// Restores kernel state owned by the session and releases its resources.
/// Call this before the process exits. The socket carrier uses an app-backed
/// receive-queue header until this function restores the six kernel queue
/// words. Closing that socket first can panic the kernel.
FOUNDATION_EXPORT int krw_deinit(void);

/// Copies `size` bytes from mapped kernel virtual address `kaddr` into the
/// caller-owned `output` buffer. The range can be unaligned and can cross
/// kernel pages. A zero-byte request succeeds without accessing either range.
FOUNDATION_EXPORT int krw_kreadbuf(uint64_t kaddr,
                                   void *output,
                                   size_t size);

/// Copies `size` bytes from the caller-owned `input` buffer to mapped kernel
/// virtual address `kaddr`. The range can be unaligned and can cross kernel
/// pages. Terminus preserves bytes outside the requested range.
FOUNDATION_EXPORT int krw_kwritebuf(uint64_t kaddr,
                                    const void *input,
                                    size_t size);

/* Translate a 16 KiB-aligned physical page to its kernel physical-aperture
 * alias (the writable mapping XNU uses for page-table pages). Requires the
 * stable socket carrier to be active. */
FOUNDATION_EXPORT int krw_kphys_alias(uint64_t physical, uint64_t *alias);

/* Kernel physical-aperture alias of the socket carrier's app-owned 16 KiB
 * page (0 until the stable socket carrier is active). */
FOUNDATION_EXPORT uint64_t krw_kcarrier_page_alias(void);

FOUNDATION_EXPORT BOOL krw_is_ready(void);
FOUNDATION_EXPORT KRWInfo krw_info(void);
FOUNDATION_EXPORT NSString *krw_last_error(void);

/// Legacy TweakCore/RemoteCall buffer API, implemented on top of the byte
/// range primitive in krw_legacy.m. The socket carrier has no ANE sessions,
/// so the bulk-session entry points are no-ops and always report success.
FOUNDATION_EXPORT int krw_kread_bulk_session_begin(void);
FOUNDATION_EXPORT int krw_kread_bulk_session_end(void);
FOUNDATION_EXPORT BOOL krw_bulk_session_active(void);
FOUNDATION_EXPORT int krw_kzero64(uint64_t kaddr);
FOUNDATION_EXPORT int krw_kmax64(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kwrite64_exact(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_kwrite64_observed(uint64_t kaddr, uint64_t value);
FOUNDATION_EXPORT int krw_transport_quiesce(uint32_t timeout_ms);

NS_ASSUME_NONNULL_END
