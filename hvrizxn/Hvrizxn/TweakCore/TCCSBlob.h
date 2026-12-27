#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Installs a writable, forged "platform binary" cs_blob on the dylib's vnode
/// (through the writable ubc_info.cs_blobs field) so AMFI's library-validation
/// check allows a dev-signed dylib to be loaded into a platform process.
/// The real cs_blob is copied and only the platform/validation bits are
/// changed; the original signed pointer is restored by TCCSBlobRestore().
FOUNDATION_EXPORT BOOL TCCSBlobPrepareFakePlatformForDylib(
    NSString *path, NSString * _Nullable * _Nullable summary, NSError **error);
FOUNDATION_EXPORT void TCCSBlobRestore(void);

NS_ASSUME_NONNULL_END
