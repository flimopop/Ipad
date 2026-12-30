#import <Foundation/Foundation.h>
#import "TCProcess.h"

@class TCKernel;

NS_ASSUME_NONNULL_BEGIN

/* Flip the current process's fresh anonymous mapping to an executable
 * XNU_USER_DEBUG mapping through its writable vm_map_entry flags, then call
 * a tiny payload as a proof of in-process code execution. */
FOUNDATION_EXPORT BOOL TCExecProbeSelfTest(NSString * _Nullable * _Nullable summary,
                                            NSError * _Nullable * _Nullable error);

/* Remap TweakCoreHook.dylib __TEXT from Hvrizxn into the target task with
 * mach_vm_remap using a task port fetched by the target via task_for_pid. */
FOUNDATION_EXPORT BOOL TCExecProbeRemapTest(uint64_t targetProcAddress,
                                            pid_t selfPid,
                                            NSString * _Nullable * _Nullable summary,
                                            NSError * _Nullable * _Nullable error);

/* Same probe against a remote task (SpringBoard) using the active Duo
 * general session. The mapping, payload write, protection change and call
 * all happen inside the target process via RemoteCall. */
FOUNDATION_EXPORT BOOL TCExecProbeRemote(uint64_t targetProcAddress,
                                         pid_t attachPid,
                                         NSString * _Nullable * _Nullable summary,
                                         NSError * _Nullable * _Nullable error);

/* Scan uid-501 processes' proc_ro->syscall_filter_mask for SYS_ptrace (26)
 * set and sandbox_check("system-debug") allowed; returns candidate names. */
FOUNDATION_EXPORT NSArray<NSString *> *EPCollectMaskTracerCandidates(TCKernel *kernel);

/* All-uid process scan for Duo-hijackable ptrace tracers (mask NULL or bit26,
 * sandbox allows system-debug); priority daemons first. */
FOUNDATION_EXPORT NSArray<TCProcessInfo *> *EPCollectAllMaskTracerCandidates(TCKernel *kernel);

/* Read proc's TXMAddressSpace_t->allowsInvalidCode word (txm+0x30). */
FOUNDATION_EXPORT BOOL EPReadProcTXMAllows(TCKernel *kernel,
                                            uint64_t procAddress,
                                            uint64_t *allowsOut);

/* Read proc->cred->label OSEntitlements state/blob and log which key
 * entitlements (get-task-allow, task_for_pid-allow, ...) are present. */
FOUNDATION_EXPORT void TCExecDumpProcEntitlements(TCKernel *kernel,
                                                  uint64_t procAddress,
                                                  NSString *tag);

/* POSIX_SPAWN_START_SUSPENDED child with kern_exec's local map pointer
 * patched to SpringBoard's vm_map just before swap_task_map(), so the child's
 * task->map gets a valid PAC signature for that map. Then PT_ATTACHEXC from
 * Hvrizxn to the suspended child drives cs_allow_invalid(child) into
 * SpringBoard's TXM AllowInvalidCode selector. */
FOUNDATION_EXPORT BOOL TCExecSpawnChildAttachProbe(NSString * _Nullable * _Nullable summary,
                                                   NSError * _Nullable * _Nullable error);

/* Hijacked tracer process calls ptrace(PT_ATTACHEXC, our pid) while our
 * task->map temporarily points at SpringBoard's vm_map, steering
 * cs_allow_invalid()'s TXM AllowInvalidCode selector into SpringBoard's
 * TXM address space. */
FOUNDATION_EXPORT BOOL TCExecTracerAttachProbe(pid_t tracerPid,
                                               NSString * _Nullable * _Nullable summary,
                                               NSError * _Nullable * _Nullable error);

/* Call ptrace(PT_TRACE_ME) in-process while task->map temporarily aliases
 * SpringBoard's vm_map; a helper pthread parks the Sandbox system-debug
 * denial inside the evaluator's reporting lock and zeroes its verdict on our
 * kernel stack so mac_proc_check_debug returns 0. */
FOUNDATION_EXPORT BOOL TCExecSelfTraceAttachProbe(NSString * _Nullable * _Nullable summary,
                                                  NSError * _Nullable * _Nullable error);

/* Call ptrace(PT_TRACE_ME) remotely inside SpringBoard (active Duo general
 * session targeting SpringBoard). The Sandbox system-debug denial is parked
 * in the evaluator reporting lock and its verdict zeroed via EPSBLOCK helper;
 * cs_allow_invalid(SpringBoard) then flips its own TXM allowsInvalidCode bit. */
FOUNDATION_EXPORT BOOL TCExecSpringBoardSelfTraceProbe(NSString * _Nullable * _Nullable summary,
                                                       NSError * _Nullable * _Nullable error);

/* Try mmap(MAP_JIT) remotely inside SpringBoard (active Duo session) and
 * dump SpringBoard pmap TXM address-space words before/after to see whether
 * TXM AllowJITRegion state changes even when AMFI later denies the mapping. */
FOUNDATION_EXPORT BOOL TCExecSpringBoardJITProbe(NSString * _Nullable * _Nullable summary,
                                                 NSError * _Nullable * _Nullable error);

/* Kernel pmap leaf/block PTE for a kernel VA. Bit 7 is AP[2] (1 = RO). */
FOUNDATION_EXPORT BOOL EPKernelLeafInfoPublic(TCKernel *kernel, uint64_t kva,
                                               uint64_t *pteOut);

/* Run a batch of file-driven recon commands (PING/PROCS/R/M/W/WF) for the
 * watcher agent and return text output. docsDir is the app's Documents dir. */
FOUNDATION_EXPORT NSString *TCReconRunBatch(TCKernel *kernel, NSString *cmdText,
                                            NSString *docsDir);

/* Temporary SpringBoard p_proc_ro forgery (syscall_filter_mask=NULL) used to
 * let SpringBoard call ptrace without the protobox syscall allowlist. */
FOUNDATION_EXPORT BOOL EPIsSpringBoardProcROForged(void);
FOUNDATION_EXPORT void EPRestoreSpringBoardProcRO(TCKernel *kernel);

NS_ASSUME_NONNULL_END
