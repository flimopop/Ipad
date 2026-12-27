#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Makes the dylib's real read-only cs_blob report itself as a platform
/// binary by writing its platform flag through the writable physical-aperture
/// alias of the RO-zone page (the same page zalloc_ro_mut writes via
/// phystokv). AMFI's library-validation check then accepts the dev-signed
/// dylib inside a platform process. The original byte is restored by
/// TCCSBlobRestore() after the remote dlopen attempt.
FOUNDATION_EXPORT BOOL TCCSBlobPrepareFakePlatformForDylib(
    NSString *path, NSString * _Nullable * _Nullable summary, NSError **error);
FOUNDATION_EXPORT void TCCSBlobRestore(void);

NS_ASSUME_NONNULL_END
