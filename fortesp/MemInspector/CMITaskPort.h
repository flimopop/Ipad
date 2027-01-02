#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <sys/types.h>

NS_ASSUME_NONNULL_BEGIN

typedef struct {
    pid_t pid;
    uint64_t procAddr;
    uint64_t taskAddr;
    uint64_t vmMapAddr;
    mach_port_t taskPort; // mach_task_self() when isOwnTask, MACH_PORT_NULL for remote
    BOOL isOwnTask;
} CMITaskPortHandle;

/// Ensures Cyanide's kernel R/W session is active (calls kernel_session_start if needed).
BOOL CMITaskPortEnsureKRW(NSError * _Nullable * _Nullable error);

/// Resolves PID for a running process name (via libproc / kernel proc walk).
pid_t CMITaskPortFindPIDByName(NSString *name);

/// Resolves `proc`, `task`, and `vm_map` for `pid` using Cyanide's kernel R/W primitives
/// without forging `ipc_port.ip_kobject` (safe on PAC/SPTM kernels).
BOOL CMITaskPortAcquireForPID(pid_t pid,
                               CMITaskPortHandle *outHandle,
                               NSError * _Nullable * _Nullable error);

/// Releases a previously acquired handle.
void CMITaskPortRelease(CMITaskPortHandle *handle);

NS_ASSUME_NONNULL_END
