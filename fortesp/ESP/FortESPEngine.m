// FortESPEngine.m — external Fortnite ESP loop for FortESP.

#import "FortESPEngine.h"
#import "FortOffsets.h"
#import "ESPMemory.h"
#import "../Overlay/SBOOverlayController.h"
#import "../Overlay/SBOSharedMemory.h"
#import "../MemInspector/CMITaskPort.h"
#import "../MemInspector/CMIDylibEnumerator.h"
#import "../MemInspector/CMIVMWrapper.h"
#import "../kexploit/kernel_session.h"
#import "../kexploit/kutils.h"
#import "../kexploit/krw.h"
#import "../kexploit/offsets.h"
#import "../terminus/sources/krw/rc_layout.h"
#import <mach-o/loader.h>
#import <pthread.h>
#import <stdatomic.h>
#import <math.h>
#import <stdio.h>
#import <time.h>
#import <unistd.h>
#import <QuartzCore/QuartzCore.h>

// libproc is not exposed in the public iOS SDK; call the dyld-exported symbol.
extern int proc_name(int pid, void *buffer, uint32_t bufferSize);

#define ESP_MAX_ENTITIES   48
#define ESP_MAX_PLAYERS    256
#define ESP_CMDS_CAPACITY  SBO_MAX_COMMANDS

typedef struct { double x, y, z; } EspVec3;

typedef struct {
    EspVec3 loc;
    EspVec3 fwd;
    EspVec3 right;
    EspVec3 up;
    double tanHalfH;
    double tanHalfV;
    float fov;
    BOOL valid;
} EspCamera;

typedef struct {
    double dist;
    float x, y, w, h;
    float healthFrac; // <0 unknown
    char name[40];
} EspEntity;

static void *FortESPEngineThreadMain(void *arg);

static inline BOOL esp_is_full_ptr(uint64_t p) {
    return p >= 0x100000000ULL && p < 0x10000000000ULL && (p & 7ULL) == 0;
}

static inline BOOL esp_is_user_ptr(uint64_t p) {
    return p >= 0x100000000ULL && p < 0x10000000000ULL && (p & 7ULL) == 0;
}

static inline BOOL esp_is_heap_ptr(uint64_t p) {
    return p >= 0x7000000000ULL && p < 0x8000000000ULL && (p & 7ULL) == 0;
}

static inline EspVec3 esp_v3(double x, double y, double z) {
    EspVec3 v = { x, y, z };
    return v;
}
static inline EspVec3 esp_sub(EspVec3 a, EspVec3 b) {
    return esp_v3(a.x - b.x, a.y - b.y, a.z - b.z);
}
static inline double esp_dot(EspVec3 a, EspVec3 b) {
    return a.x * b.x + a.y * b.y + a.z * b.z;
}
static inline BOOL esp_finite3(double x, double y, double z) {
    return isfinite(x) && isfinite(y) && isfinite(z);
}

static NSString *const kFortESPErrorDomain = @"com.smith.fortesp";

@interface FortESPEngine () {
    ESPMemory *_memory;
    CMITaskPortHandle _handle;
    BOOL _handleValid;
    pthread_t _thread;
    atomic_bool _stopFlag;
    atomic_bool _refreshFlag;
    uint64_t _lastWorld;
    uint64_t _baseAddress;
    BOOL _attachAttempted;
    double _lastAttachAttempt;
    SBODrawCmd *_cmdBuf;
    int _tickCounter;
}
- (void)runLoop;
@property (atomic, readwrite) BOOL running;
@property (atomic, readwrite, copy) NSString *statusText;
@property (atomic, readwrite) int targetPID;
@property (atomic, readwrite) int playerCount;
@property (atomic, readwrite) int drawnCount;
@property (atomic, readwrite) double fps;
@property (atomic, readwrite) uint64_t worldAddress;
@property (atomic, readwrite) uint64_t baseAddress;
@property (atomic, readwrite) NSUInteger mappedPages;
@property (atomic, readwrite) uint64_t mapOperations;
@property (atomic, readwrite) double lastFrameMs;
@property (atomic, readwrite, getter=isTargetAttached) BOOL targetAttached;
@end

@implementation FortESPEngine

+ (instancetype)sharedEngine {
    static FortESPEngine *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[FortESPEngine alloc] init];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        atomic_init(&_stopFlag, false);
        atomic_init(&_refreshFlag, false);
        _drawBoxes = YES;
        _drawNames = YES;
        _drawHealth = YES;
        _drawLines = NO;
        _drawHeader = YES;
        _canvasWidth = 1366.0f;
        _canvasHeight = 1024.0f;
        _statusText = @"idle";
        _cmdBuf = (SBODrawCmd *)calloc(ESP_CMDS_CAPACITY, sizeof(SBODrawCmd));
    }
    return self;
}

- (void)dealloc {
    [self stop];
    free(_cmdBuf);
}

#pragma mark - Public control

- (BOOL)startWithError:(NSError * _Nullable * _Nullable)error {
    if (self.running) return YES;
    if (!_cmdBuf) {
        if (error) *error = [NSError errorWithDomain:kFortESPErrorDomain code:-1
                                             userInfo:@{NSLocalizedDescriptionKey: @"command buffer allocation failed"}];
        return NO;
    }
    if (!kernel_session_ready() || !kernel_session_active()) {
        int rc = kernel_session_start();
        if (rc != 0 || !kernel_session_ready()) {
            if (error) *error = [NSError errorWithDomain:kFortESPErrorDomain code:rc
                                                 userInfo:@{NSLocalizedDescriptionKey:
                                                     [NSString stringWithFormat:@"kernel_session_start failed (%d)", rc]}];
            return NO;
        }
    }
    atomic_store(&_stopFlag, false);
    atomic_store(&_refreshFlag, true);
    _attachAttempted = NO;
    _tickCounter = 0;
    self.running = YES;
    self.statusText = @"starting";
    int pr = pthread_create(&_thread, NULL, FortESPEngineThreadMain, (__bridge void *)self);
    if (pr != 0) {
        self.running = NO;
        if (error) *error = [NSError errorWithDomain:kFortESPErrorDomain code:pr
                                             userInfo:@{NSLocalizedDescriptionKey:
                                                 [NSString stringWithFormat:@"pthread_create failed (%d)", pr]}];
        return NO;
    }
    return YES;
}

- (void)stop {
    if (!self.running) {
        [self detachTarget];
        return;
    }
    atomic_store(&_stopFlag, true);
    pthread_join(_thread, NULL);
    self.running = NO;
    [self detachTarget];
    self.statusText = @"stopped";
}

- (void)requestTargetRefresh {
    atomic_store(&_refreshFlag, true);
}

#pragma mark - Target attach

- (pid_t)findFortnitePID {
    static const char *names[] = {
        "FortniteClient-IOS-Shipping",
        "FortniteClient-I",
        "FortniteClient"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        pid_t p = RCDemoPIDForName(names[i]);
        if (p > 1) return p;
    }
    // libproc prefix probe (p_comm / short name is truncated to 15-16 chars).
    for (pid_t pid = 2; pid <= 99999; pid++) {
        char nm[64] = {0};
        if (proc_name(pid, nm, sizeof(nm)) > 0 && strncmp(nm, "Fortnite", 8) == 0) {
            return pid;
        }
    }
    // Kernel proc walk by long name (p_name).
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        uint64_t proc = proc_find_by_name(names[i]);
        if (proc) {
            uint32_t pid = kread32(proc + off_proc_p_pid);
            if (pid > 1) return (pid_t)pid;
        }
    }
    return -1;
}

- (uint64_t)resolveMainExecutableBaseForHandle:(const CMITaskPortHandle *)handle {
    NSError *err = nil;
    NSArray<CMIImageInfo *> *images = [CMIDylibEnumerator loadedImagesInTarget:handle error:&err];
    uint64_t bestBase = 0;
    uint64_t bestSize = 0;
    for (CMIImageInfo *img in images) {
        if (img.filetype == MH_EXECUTE && img.loadAddress != 0) {
            if (img.textSize >= bestSize) {
                bestSize = img.textSize;
                bestBase = img.loadAddress;
            }
        }
    }
    [CMIVMWrapper clearPageCache];
    if (!bestBase) {
        // Fallback: lowest executable Mach-O region that looks like a big image.
        NSArray<CMIVMRegionInfo *> *regions = [CMIVMWrapper regionsInTarget:handle limit:0 error:nil];
        for (CMIVMRegionInfo *r in regions) {
            if ((r.protection & VM_PROT_EXECUTE) && r.size >= 0x2000000ULL) {
                if (!bestBase || r.startAddress < bestBase) bestBase = r.startAddress;
            }
        }
        [CMIVMWrapper clearPageCache];
    }
    return bestBase;
}

- (BOOL)attachTargetWithError:(NSError * _Nullable * _Nullable)error {
    [self detachTarget];
    pid_t pid = [self findFortnitePID];
    if (pid <= 1) {
        if (error) *error = [NSError errorWithDomain:kFortESPErrorDomain code:-10
                                             userInfo:@{NSLocalizedDescriptionKey: @"Fortnite process not found"}];
        return NO;
    }
    CMITaskPortHandle h;
    if (!CMITaskPortAcquireForPID(pid, &h, error)) {
        return NO;
    }
    uint64_t base = [self resolveMainExecutableBaseForHandle:&h];
    if (!base) {
        CMITaskPortRelease(&h);
        if (error) *error = [NSError errorWithDomain:kFortESPErrorDomain code:-11
                                             userInfo:@{NSLocalizedDescriptionKey: @"Fortnite main image base not resolved"}];
        return NO;
    }
    ESPMemory *mem = [[ESPMemory alloc] initWithVMMap:h.vmMapAddr];
    if (!mem) {
        CMITaskPortRelease(&h);
        if (error) *error = [NSError errorWithDomain:kFortESPErrorDomain code:-12
                                             userInfo:@{NSLocalizedDescriptionKey: @"page cache allocation failed"}];
        return NO;
    }
    _handle = h;
    _handleValid = YES;
    _memory = mem;
    _baseAddress = base;
    _lastWorld = 0;
    self.targetPID = pid;
    self.baseAddress = base;
    self.targetAttached = YES;
    self.worldAddress = 0;
    return YES;
}

- (void)detachTarget {
    [_memory clearCache];
    _memory = nil;
    if (_handleValid) {
        CMITaskPortRelease(&_handle);
        _handleValid = NO;
    }
    _lastWorld = 0;
    self.targetAttached = NO;
    self.worldAddress = 0;
    self.playerCount = 0;
    self.drawnCount = 0;
    self.mappedPages = 0;
    self.mapOperations = 0;
}

#pragma mark - Camera & math

static BOOL EspReadCamera(ESPMemory *mem, uint64_t camMgr, EspCamera *cam) {
    if (!camMgr || !esp_is_heap_ptr(camMgr)) return NO;
    static const uint64_t cacheOffsets[2] = { OFF_CAMERAMANAGER_CAMERACACHE, OFF_CAMERAMANAGER_LASTCACHE };
    for (int attempt = 0; attempt < 2; attempt++) {
        uint8_t buf[CAMERA_CACHE_READ_SIZE];
        if (![mem readAt:camMgr + cacheOffsets[attempt] into:buf size:sizeof(buf)]) continue;
        double loc[3], rot[3];
        float fov = 0.0f;
        memcpy(loc, buf + CAMERA_CACHE_POV_OFFSET + OFF_POV_LOCATION, 24);
        memcpy(rot, buf + CAMERA_CACHE_POV_OFFSET + OFF_POV_ROTATION, 24);
        memcpy(&fov, buf + CAMERA_CACHE_POV_OFFSET + OFF_POV_FOV, 4);
        if (!esp_finite3(loc[0], loc[1], loc[2]) || !esp_finite3(rot[0], rot[1], rot[2])) continue;
        if (!isfinite(fov) || fov < 20.0f || fov > 170.0f) continue;
        if (fabs(loc[0]) < 1e-3 && fabs(loc[1]) < 1e-3 && fabs(loc[2]) < 1e-3) continue;
        if (fabs(loc[0]) > 5e7 || fabs(loc[1]) > 5e7 || fabs(loc[2]) > 5e6) continue;

        double P = rot[0] * M_PI / 180.0;
        double Y = rot[1] * M_PI / 180.0;
        double R = rot[2] * M_PI / 180.0;
        double cp = cos(P), sp = sin(P), cy = cos(Y), sy = sin(Y), cr = cos(R), sr = sin(R);
        EspVec3 fwd = esp_v3(cp * cy, cp * sy, sp);
        EspVec3 right0 = esp_v3(-sy, cy, 0.0);
        EspVec3 up0 = esp_v3(-sp * cy, -sp * sy, cp);
        EspVec3 right = esp_v3(right0.x * cr + up0.x * sr,
                               right0.y * cr + up0.y * sr,
                               right0.z * cr + up0.z * sr);
        EspVec3 up = esp_v3(up0.x * cr - right0.x * sr,
                            up0.y * cr - right0.y * sr,
                            up0.z * cr - right0.z * sr);
        cam->loc = esp_v3(loc[0], loc[1], loc[2]);
        cam->fwd = fwd;
        cam->right = right;
        cam->up = up;
        cam->fov = fov;
        cam->tanHalfH = tan((double)fov * M_PI / 360.0);
        cam->valid = YES;
        return YES;
    }
    return NO;
}

static BOOL EspProject(const EspCamera *cam, EspVec3 p, float screenW, float screenH,
                       float *outX, float *outY, double *outDepth) {
    if (!cam->valid) return NO;
    EspVec3 d = esp_sub(p, cam->loc);
    double xc = esp_dot(d, cam->right);
    double yc = esp_dot(d, cam->up);
    double zc = esp_dot(d, cam->fwd);
    if (outDepth) *outDepth = zc;
    if (zc <= 1.0) return NO;
    double tanHalfV = cam->tanHalfH * (double)screenH / (double)screenW;
    double ndcX = xc / (zc * cam->tanHalfH);
    double ndcY = yc / (zc * tanHalfV);
    *outX = (float)((ndcX * 0.5 + 0.5) * (double)screenW);
    *outY = (float)((0.5 - ndcY * 0.5) * (double)screenH);
    return isfinite(*outX) && isfinite(*outY);
}

#pragma mark - Entity helpers

static int EspReadTeamIndex(ESPMemory *mem, uint64_t ps) {
    uint64_t team = [mem u64At:ps + OFF_FORTPLAYERSTATE_PLAYERTEAM];
    if (!esp_is_heap_ptr(team)) team = [mem u64At:ps + OFF_FORTPLAYERSTATE_PLAYERTEAMPRIV];
    if (!esp_is_heap_ptr(team)) return -1;
    return (int)[mem u8At:team + OFF_FORTTEAMINFO_TEAM];
}

static void EspReadPlayerName(ESPMemory *mem, uint64_t ps, char *out, size_t outSize) {
    out[0] = '\0';
    if (outSize < 2) return;
    uint64_t data = [mem u64At:ps + OFF_PLAYERSTATE_PLAYERNAME];
    uint32_t count = [mem u32At:ps + OFF_PLAYERSTATE_PLAYERNAME + 8];
    uint32_t maxLen = [mem u32At:ps + OFF_PLAYERSTATE_PLAYERNAME + 12];
    if (!esp_is_user_ptr(data) || count == 0 || count > 64 || maxLen < count) {
        snprintf(out, outSize, "Player");
        return;
    }
    uint16_t buf[64];
    size_t n = count > 64 ? 64 : count;
    if (![mem readAt:data into:buf size:n * sizeof(uint16_t)]) {
        snprintf(out, outSize, "Player");
        return;
    }
    size_t o = 0;
    for (size_t i = 0; i < n && o + 1 < outSize; i++) {
        uint16_t c = buf[i];
        if (c == 0) break;
        if (c >= 0x20 && c < 0x7f) out[o++] = (char)c;
        else if (c > 0x7f) out[o++] = '?';
        else out[o++] = ' ';
    }
    while (o > 0 && out[o - 1] == ' ') o--;
    if (o == 0) snprintf(out, outSize, "Player");
    else out[o] = '\0';
}

static int EspEntityCompare(const void *a, const void *b) {
    const EspEntity *ea = (const EspEntity *)a;
    const EspEntity *eb = (const EspEntity *)b;
    if (ea->dist < eb->dist) return -1;
    if (ea->dist > eb->dist) return 1;
    return 0;
}

#pragma mark - Frame tick

- (void)submitFrameWithCount:(uint32_t)count {
    if (count == 0) {
        [[SBOOverlayController sharedController] clearAll];
        return;
    }
    [[SBOOverlayController sharedController] submitCommands:_cmdBuf count:count error:nil];
}

- (void)tick {
    double t0 = CACurrentMediaTime();
    SBOOverlayController *overlay = [SBOOverlayController sharedController];
    if (!overlay.isActive) {
        self.statusText = @"overlay inactive";
        return;
    }
    if (atomic_exchange(&_refreshFlag, false)) {
        [self detachTarget];
        _attachAttempted = NO;
    }
    if (!_handleValid) {
        double now = CACurrentMediaTime();
        if (!_attachAttempted || now - _lastAttachAttempt > 1.0) {
            _attachAttempted = YES;
            _lastAttachAttempt = now;
            NSError *err = nil;
            if ([self attachTargetWithError:&err]) {
                self.statusText = [NSString stringWithFormat:@"attached pid=%d base=0x%llx", self.targetPID, self.baseAddress];
            } else {
                self.statusText = [NSString stringWithFormat:@"waiting: %@", err.localizedDescription ?: @"no target"];
                [overlay clearAll];
            }
        }
        return;
    }

    _tickCounter++;
    if ((_tickCounter % 150) == 0) {
        // Liveness: drop the handle when Fortnite exits.
        if (proc_find(self.targetPID) == 0) {
            [self detachTarget];
            _attachAttempted = NO;
            return;
        }
    }

    ESPMemory *mem = _memory;
    uint64_t world = [mem u64At:_baseAddress + OFF_GWORLD_FROM_BASE];
    if (!esp_is_full_ptr(world)) {
        [overlay clearAll];
        self.playerCount = 0;
        self.drawnCount = 0;
        self.worldAddress = 0;
        self.mappedPages = mem.mappedPages;
        self.mapOperations = mem.mapOperations;
        return;
    }
    if (world != _lastWorld) {
        if (_lastWorld != 0) {
            // Match / map change: drop stale page mappings before reading the
            // new world's objects.
            [mem clearCache];
        }
        _lastWorld = world;
        self.worldAddress = world;
    }

    uint64_t gameState = [mem u64At:world + OFF_WORLD_GAMESTATE];
    uint64_t gameInstance = [mem u64At:world + OFF_WORLD_OWNING_GAMEINSTANCE];
    if (!esp_is_heap_ptr(gameState) || !esp_is_heap_ptr(gameInstance)) {
        [overlay clearAll];
        return;
    }

    // Local player chain.
    uint64_t lpArrayData = [mem u64At:gameInstance + OFF_GAMEINSTANCE_LOCALPLAYERS];
    uint32_t lpCount = [mem u32At:gameInstance + OFF_GAMEINSTANCE_LOCALPLAYERS + 8];
    uint32_t lpMax = [mem u32At:gameInstance + OFF_GAMEINSTANCE_LOCALPLAYERS + 12];
    if (!esp_is_heap_ptr(lpArrayData) || lpCount == 0 || lpCount > 8 || lpMax < lpCount) {
        [overlay clearAll];
        return;
    }
    uint64_t localPlayer = [mem u64At:lpArrayData];
    if (!esp_is_heap_ptr(localPlayer)) { [overlay clearAll]; return; }
    uint64_t pc = [mem u64At:localPlayer + OFF_LOCALPLAYER_PLAYERCONTROLLER];
    if (!esp_is_heap_ptr(pc)) { [overlay clearAll]; return; }
    uint64_t camMgr = [mem u64At:pc + OFF_PLAYERCONTROLLER_CAMERAMANAGER];
    uint64_t localPawn = [mem u64At:pc + OFF_PLAYERCONTROLLER_PAWN];
    uint64_t localPS = [mem u64At:pc + OFF_PLAYERCONTROLLER_PLAYERSTATE];

    EspCamera cam = {0};
    if (!EspReadCamera(mem, camMgr, &cam)) {
        [overlay clearAll];
        self.statusText = [NSString stringWithFormat:@"no camera (pc=0x%llx cm=0x%llx)", pc, camMgr];
        return;
    }

    int localTeam = -1;
    if (esp_is_heap_ptr(localPS)) {
        localTeam = EspReadTeamIndex(mem, localPS);
    }

    // GameState::PlayerArray
    uint64_t paData = [mem u64At:gameState + OFF_GAMESTATE_PLAYERARRAY];
    uint32_t paCount = [mem u32At:gameState + OFF_GAMESTATE_PLAYERARRAY + 8];
    uint32_t paMax = [mem u32At:gameState + OFF_GAMESTATE_PLAYERARRAY + 12];
    if (!esp_is_heap_ptr(paData) || paCount > ESP_MAX_PLAYERS || paMax < paCount) {
        [overlay clearAll];
        self.playerCount = 0;
        self.drawnCount = 0;
        return;
    }
    self.playerCount = (int)paCount;
    if (paCount == 0) {
        [overlay clearAll];
        self.drawnCount = 0;
        return;
    }

    uint64_t players[ESP_MAX_PLAYERS];
    uint32_t toRead = paCount;
    if (![mem readAt:paData into:players size:(size_t)toRead * sizeof(uint64_t)]) {
        [overlay clearAll];
        return;
    }

    float W = self.canvasWidth, H = self.canvasHeight;
    if (W < 100.0f || H < 100.0f) { W = 1366.0f; H = 1024.0f; }

    EspEntity *entities = (EspEntity *)calloc(ESP_MAX_ENTITIES, sizeof(EspEntity));
    if (!entities) return;
    int entityCount = 0;

    for (uint32_t i = 0; i < toRead && entityCount < ESP_MAX_ENTITIES; i++) {
        uint64_t ps = players[i];
        if (!esp_is_heap_ptr(ps) || ps == localPS) continue;
        uint64_t pawn = [mem u64At:ps + OFF_PLAYERSTATE_PAWNPRIVATE];
        if (!esp_is_heap_ptr(pawn) || pawn == localPawn) continue;
        if ([mem u64At:pawn + OFF_PAWN_PLAYERSTATE] != ps) continue;

        uint8_t dying = [mem u8At:pawn + OFF_FORTPAWN_ISDYING];
        if (dying != 0) continue;

        int team = EspReadTeamIndex(mem, ps);
        if (localTeam >= 0 && team == localTeam) continue;

        uint64_t root = [mem u64At:pawn + OFF_ACTOR_ROOTCOMPONENT];
        if (!esp_is_heap_ptr(root)) continue;
        double posd[3];
        if (![mem readAt:root + OFF_SCENECOMPONENT_CTW + OFF_CTW_TRANSLATION into:posd size:24]) continue;
        if (!esp_finite3(posd[0], posd[1], posd[2])) continue;
        if (fabs(posd[0]) > 5e7 || fabs(posd[1]) > 5e7 || fabs(posd[2]) > 5e6) continue;
        EspVec3 pos = esp_v3(posd[0], posd[1], posd[2]);

        double dist = sqrt((pos.x - cam.loc.x) * (pos.x - cam.loc.x) +
                           (pos.y - cam.loc.y) * (pos.y - cam.loc.y) +
                           (pos.z - cam.loc.z) * (pos.z - cam.loc.z));
        if (dist > 60000.0) continue; // 600 m cap

        float radius = [mem f32At:pawn + OFF_FORTPAWN_CAPSULE_RADIUS];
        float halfH = [mem f32At:pawn + OFF_FORTPAWN_CAPSULE_HALFHEIGHT];
        if (!(radius >= 10.0f && radius <= 200.0f)) radius = 38.0f;
        if (!(halfH >= 20.0f && halfH <= 300.0f)) halfH = 90.0f;

        EspVec3 topW = esp_v3(pos.x, pos.y, pos.z + halfH);
        EspVec3 botW = esp_v3(pos.x, pos.y, pos.z - halfH);
        EspVec3 lW = esp_v3(pos.x - cam.right.x * radius, pos.y - cam.right.y * radius, pos.z);
        EspVec3 rW = esp_v3(pos.x + cam.right.x * radius, pos.y + cam.right.y * radius, pos.z);
        float tx, ty, bx, by, lx, ly, rx, ry;
        if (!EspProject(&cam, topW, W, H, &tx, &ty, NULL)) continue;
        if (!EspProject(&cam, botW, W, H, &bx, &by, NULL)) continue;
        if (!EspProject(&cam, lW, W, H, &lx, &ly, NULL)) continue;
        if (!EspProject(&cam, rW, W, H, &rx, &ry, NULL)) continue;
        float x1 = fminf(lx, rx), x2 = fmaxf(lx, rx);
        float y1 = fminf(ty, by), y2 = fmaxf(ty, by);
        float w = x2 - x1, h = y2 - y1;
        if (!(h >= 3.0f) || !(w >= 2.0f)) continue;
        if (h > H * 2.0f) continue;
        if (x2 < -80.0f || x1 > W + 80.0f || y2 < -80.0f || y1 > H + 80.0f) continue;

        EspEntity *e = &entities[entityCount];
        e->dist = dist;
        e->x = x1; e->y = y1; e->w = w; e->h = h;
        e->healthFrac = -1.0f;

        float cur = -1.0f, mx = -1.0f;
        uint64_t hs = [mem u64At:pawn + OFF_FORTPAWN_HEALTHSET];
        if (esp_is_heap_ptr(hs)) {
            cur = [mem f32At:hs + OFF_FORTHEALTHSET_HEALTH];
            mx = [mem f32At:hs + OFF_FORTHEALTHSET_MAXHEALTH];
            if (isfinite(cur) && isfinite(mx) && mx > 1.0f && mx < 100000.0f && cur >= 0.0f && cur <= mx + 1.0f) {
                e->healthFrac = cur / mx;
            }
        }
        EspReadPlayerName(mem, ps, e->name, sizeof(e->name));
        entityCount++;
    }

    qsort(entities, (size_t)entityCount, sizeof(EspEntity), EspEntityCompare);

    int limit = entityCount;
    if (limit > ESP_MAX_ENTITIES) limit = ESP_MAX_ENTITIES;
    uint32_t idx = 0;

    if (self.drawHeader) {
        char hdr[48];
        snprintf(hdr, sizeof(hdr), "FortESP p=%d fps=%.0f", entityCount, self.fps);
        SBOPushText(_cmdBuf, &idx, 14.0f, 10.0f, 12.0f, 0xFFFFFFFFu, hdr);
    }

    int drawn = 0;
    for (int i = 0; i < limit; i++) {
        if (idx + 8 >= ESP_CMDS_CAPACITY) break;
        EspEntity *e = &entities[i];
        float x = e->x, y = e->y, w = e->w, h = e->h;

        if (self.drawBoxes) {
            SBOPushBox(_cmdBuf, &idx, x, y, w, h, 0xFF453AFFu, 1.5f);
        }
        if (self.drawHealth && e->healthFrac >= 0.0f) {
            float barW = 3.0f;
            float barX = x - 7.0f;
            float frac = e->healthFrac;
            if (frac > 1.0f) frac = 1.0f;
            if (frac < 0.0f) frac = 0.0f;
            SBOPushFillRect(_cmdBuf, &idx, barX, y, barW, h, 0x00000099u);
            uint32_t hc = frac > 0.5f ? 0x32D74BFFu : (frac > 0.25f ? 0xFF9F0AFFu : 0xFF3B30FFu);
            SBOPushFillRect(_cmdBuf, &idx, barX, y + h * (1.0f - frac), barW, h * frac, hc);
        }
        if (self.drawNames) {
            char label[64];
            snprintf(label, sizeof(label), "%s [%dm]", e->name, (int)(e->dist / 100.0));
            SBOPushText(_cmdBuf, &idx, x, y - 15.0f, 11.0f, 0xFFFFFFFFu, label);
        }
        if (self.drawLines) {
            SBOPushLine(_cmdBuf, &idx, W * 0.5f, H, x + w * 0.5f, y + h, 0xFFFFFFB0u, 1.0f);
        }
        drawn++;
    }

    free(entities);
    [self submitFrameWithCount:idx];

    self.drawnCount = drawn;
    self.mappedPages = mem.mappedPages;
    self.mapOperations = mem.mapOperations;
    self.lastFrameMs = (CACurrentMediaTime() - t0) * 1000.0;
    _tickCounter += 0;
    if ((_tickCounter % 15) == 0) {
        self.statusText = [NSString stringWithFormat:@"pid=%d world=0x%llx players=%d drawn=%d fps=%.0f",
                           self.targetPID, world, (int)paCount, drawn, self.fps];
    }
}

#pragma mark - Thread

static void *FortESPEngineThreadMain(void *arg) {
    @autoreleasepool {
        FortESPEngine *engine = (__bridge FortESPEngine *)arg;
        [engine runLoop];
    }
    return NULL;
}

- (void)runLoop {
    double fpsWindowStart = CACurrentMediaTime();
    int fpsFrames = 0;
    while (!atomic_load(&_stopFlag)) {
        @autoreleasepool {
            [self tick];
        }
        fpsFrames++;
        double now = CACurrentMediaTime();
        if (now - fpsWindowStart >= 1.0) {
            self.fps = (double)fpsFrames / (now - fpsWindowStart);
            fpsFrames = 0;
            fpsWindowStart = now;
        }
        if (!_handleValid) usleep(200000);
        else usleep(33333);
    }
}

@end
