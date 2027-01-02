#import "CMITaskPort.h"
#import "CMIVMWrapper.h"
#import "../kexploit/kernel_session.h"
#import "../kexploit/krw.h"
#import "../kexploit/kutils.h"
#import "../kexploit/offsets.h"
#import "../terminus/sources/krw/rc_layout.h"
#import <unistd.h>

static NSString * const kCMITaskPortErrorDomain = @"com.cyanide.meminspector.taskport";

static NSError *CMIMakeTaskPortError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:kCMITaskPortErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Unknown task port error"}];
}

BOOL CMITaskPortEnsureKRW(NSError * _Nullable * _Nullable error) {
    if (kernel_session_ready() && kernel_session_active()) {
        return YES;
    }
    int rc = kernel_session_start();
    if (rc != 0 || !kernel_session_ready()) {
        if (error) {
            *error = CMIMakeTaskPortError(rc, [NSString stringWithFormat:@"kernel_session_start failed (rc=%d)", rc]);
        }
        return NO;
    }
    return YES;
}

pid_t CMITaskPortFindPIDByName(NSString *name) {
    if (name.length == 0) return -1;
    pid_t pid = RCDemoPIDForName(name.UTF8String);
    if (pid > 0) return pid;

    if (!kernel_session_ready()) return -1;
    uint64_t proc = proc_find_by_name(name.UTF8String);
    if (!proc) return -1;
    return (pid_t)kread32(proc + off_proc_p_pid);
}

BOOL CMITaskPortAcquireForPID(pid_t pid,
                               CMITaskPortHandle *outHandle,
                               NSError * _Nullable * _Nullable error) {
    if (!outHandle) {
        if (error) *error = CMIMakeTaskPortError(-1, @"outHandle is NULL");
        return NO;
    }
    memset(outHandle, 0, sizeof(*outHandle));
    outHandle->pid = pid;
    outHandle->taskPort = MACH_PORT_NULL;

    if (pid <= 0) {
        if (error) *error = CMIMakeTaskPortError(-2, [NSString stringWithFormat:@"Invalid PID: %d", pid]);
        return NO;
    }

    if (pid == getpid()) {
        outHandle->taskPort = mach_task_self();
        outHandle->isOwnTask = YES;
        if (kernel_session_ready()) {
            outHandle->procAddr = proc_self();
            outHandle->taskAddr = task_self();
            if (outHandle->taskAddr) {
                outHandle->vmMapAddr = task_get_vm_map(outHandle->taskAddr);
            }
        }
        return YES;
    }

    if (!CMITaskPortEnsureKRW(error)) {
        return NO;
    }

    uint64_t targetProc = proc_find(pid);
    if (!targetProc) {
        if (error) *error = CMIMakeTaskPortError(-4, [NSString stringWithFormat:@"proc_find(%d) returned 0", pid]);
        return NO;
    }

    uint64_t targetTask = proc_task(targetProc);
    if (!targetTask) {
        if (error) *error = CMIMakeTaskPortError(-5, [NSString stringWithFormat:@"proc_task(0x%llx) returned 0", targetProc]);
        return NO;
    }

    uint64_t targetVMMap = task_get_vm_map(targetTask);
    if (!targetVMMap) {
        if (error) *error = CMIMakeTaskPortError(-6, [NSString stringWithFormat:@"task_get_vm_map(0x%llx) returned 0", targetTask]);
        return NO;
    }

    outHandle->procAddr = targetProc;
    outHandle->taskAddr = targetTask;
    outHandle->vmMapAddr = targetVMMap;
    outHandle->taskPort = MACH_PORT_NULL;
    outHandle->isOwnTask = NO;
    return YES;
}

void CMITaskPortRelease(CMITaskPortHandle *handle) {
    if (!handle) return;
    if (handle->vmMapAddr) {
        [CMIVMWrapper clearPageCacheForVMMap:handle->vmMapAddr];
    }
    memset(handle, 0, sizeof(*handle));
    handle->taskPort = MACH_PORT_NULL;
}
