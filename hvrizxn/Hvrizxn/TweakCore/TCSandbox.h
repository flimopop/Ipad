#import <Foundation/Foundation.h>

@class TCKernel;

NS_ASSUME_NONNULL_BEGIN

/// KRW-only sandbox file-extension unlock (ported from FilzaJailed27's
/// sandbox_token.m, verified on iOS 27.0-27.2.1). Consumes an ordinary
/// read-write extension for our own container, locates its kernel record via
/// proc_ro -> ucred -> cr_label -> sandbox -> extension set, clears the stored
/// path length (making the record a prefix of every path), issues read-write
/// extensions for "/" and "/private/var", releases the wide-open record and
/// consumes the issued tokens in this process. Returns YES when at least one
/// token was consumed.
FOUNDATION_EXPORT BOOL TCSandboxGrantWideReadWrite(TCKernel *kernel);

NS_ASSUME_NONNULL_END
