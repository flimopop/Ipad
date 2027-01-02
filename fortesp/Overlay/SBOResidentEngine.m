#import "SBOResidentEngine.h"
#import "SBOSharedMemory.h"
#import "../kexploit/kutils.h"
#import "../TaskRop/RemoteCall.h"
#import "../TaskRop/VM.h"
#import "../tweaks/remote_objc.h"
#import <UIKit/UIKit.h>
#import <sys/mman.h>
#import <dlfcn.h>

static NSString * const kSBOResidentErrorDomain = @"com.werse.terminus.sbo.resident";

static NSError *SBOResError(NSInteger code, NSString *msg) {
    return [NSError errorWithDomain:kSBOResidentErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: msg ?: @"Resident engine error"}];
}

typedef struct {
    const char *sel;
    const char *types;
    const char *extended;
    int instance;
} SBOShownMethod;

// Pre-resolved ObjC Class and SEL pointers written at __memory + SBO_TBL_OFFSET (0xF000)
// so JS inside SpringBoard can drive NSInvocation without needing dlsym/objc_getClass.
typedef struct __attribute__((packed)) {
    uint64_t clsCALayer;
    uint64_t clsCAShapeLayer;
    uint64_t clsCATextLayer;
    uint64_t clsCATransaction;
    uint64_t clsUIBezierPath;
    uint64_t clsUIColor;
    uint64_t clsNSTimer;
    uint64_t clsNSString;

    uint64_t selLayer;
    uint64_t selAddSublayer;
    uint64_t selSetFrame;
    uint64_t selSetHidden;
    uint64_t selSetBorderWidth;
    uint64_t selSetBorderColor;
    uint64_t selSetBackgroundColor;
    uint64_t selSetPath;
    uint64_t selSetFillColor;
    uint64_t selSetStrokeColor;
    uint64_t selSetLineWidth;
    uint64_t selSetString;
    uint64_t selSetFontSize;
    uint64_t selSetForegroundColor;
    uint64_t selSetContentsScale;
    uint64_t selBezierPath;
    uint64_t selMoveToPoint;
    uint64_t selAddLineToPoint;
    uint64_t selCGPath;
    uint64_t selColorWithRGBA;
    uint64_t selCGColor;
    uint64_t selBegin;
    uint64_t selCommit;
    uint64_t selSetDisableActions;
    uint64_t selScheduledTimer;
    uint64_t selInvalidate;
    uint64_t selStringWithUTF8;
    uint64_t selSetBounds;
    uint64_t selSetAffineTransform;

    uint64_t objWindow;
    uint64_t objRootLayer;
} SBOResolvedTable;

@interface SBOResidentEngine () {
    struct VMShmem _shmem;
}
@property (nonatomic, assign, readwrite) BOOL isReady;
@property (nonatomic, assign, readwrite) uint64_t remoteMemAddr;
@property (nonatomic, assign, readwrite) uint64_t localMemAddr;
@end

@implementation SBOResidentEngine

- (void)dealloc {
    [self teardown];
}

- (BOOL)exposeClass:(const char *)cname
           protocol:(const char *)pname
            methods:(const SBOShownMethod *)methods
              count:(int)count
              error:(NSError **)error {
    uint64_t cls = r_class(cname);
    uint64_t jsExport = r_dlsym_call(R_TIMEOUT, "objc_getProtocol", r_alloc_str("JSExport"), 0, 0, 0, 0, 0, 0, 0);
    if (!cls || !jsExport) {
        if (error) *error = SBOResError(-1, [NSString stringWithFormat:@"Missing class %s or JSExport", cname]);
        return NO;
    }

    uint64_t existing = r_dlsym_call(R_TIMEOUT, "objc_getProtocol", r_alloc_str(pname), 0, 0, 0, 0, 0, 0, 0);
    if (existing) return YES;

    uint64_t proto = r_dlsym_call(R_TIMEOUT, "objc_allocateProtocol", r_alloc_str(pname), 0, 0, 0, 0, 0, 0, 0);
    uint64_t list = r_dlsym_call(R_TIMEOUT, "calloc", (uint64_t)count + 1, 8ULL, 0, 0, 0, 0, 0, 0);
    if (!proto || !list || count > 20) {
        if (error) *error = SBOResError(-2, [NSString stringWithFormat:@"Failed to allocate protocol %s", pname]);
        return NO;
    }

    uint64_t text[20] = {0};
    for (int i = 0; i < count; i++) {
        uint64_t sel = r_sel(methods[i].sel);
        uint64_t tStr = r_alloc_str(methods[i].types);
        r_dlsym_call(R_TIMEOUT, "protocol_addMethodDescription",
                     proto, sel, tStr, 1ULL, (uint64_t)methods[i].instance, 0, 0, 0);
        uint64_t extSrc = methods[i].extended ? r_alloc_str(methods[i].extended) : tStr;
        text[i] = r_dlsym_call(R_TIMEOUT, "strdup", extSrc, 0, 0, 0, 0, 0, 0, 0);
        if (!text[i]) {
            if (error) *error = SBOResError(-3, @"strdup failed while building _extendedMethodTypes");
            return NO;
        }
    }

    remote_write(list, text, 8 * (size_t)count);
    r_dlsym_call(R_TIMEOUT, "protocol_addProtocol", proto, jsExport, 0, 0, 0, 0, 0, 0);
    r_dlsym_call(R_TIMEOUT, "objc_registerProtocol", proto, 0, 0, 0, 0, 0, 0, 0);

    struct { uint32_t size; uint32_t flags; uint64_t extended; } tail = {0};
    remote_read(proto + 64, &tail, sizeof(tail));
    if (tail.size < 80 || tail.size > 0x200 || tail.extended) {
        if (error) *error = SBOResError(-4, [NSString stringWithFormat:@"Unexpected protocol_t layout (size=%u)", tail.size]);
        return NO;
    }
    remote_write(proto + 72, &list, 8);
    uint64_t added = r_dlsym_call(R_TIMEOUT, "class_addProtocol", cls, proto, 0, 0, 0, 0, 0, 0);
    if ((added & 0xff) == 0) {
        if (error) *error = SBOResError(-5, [NSString stringWithFormat:@"class_addProtocol failed for %s", cname]);
        return NO;
    }
    return YES;
}

- (NSString *)residentScriptSource {
    // Uses ONLY NSInvocation, NSMethodSignature, and TMLBlock (proven on iOS 27).
    // __memory layout (64 KB):
    //   0x0000..0xEFFF : SBOSharedPage (up to 760 commands written by IPA)
    //   0xF000..0xF3FF : SBOResolvedTable (uint64_t pointers)
    //   0xF400..0xFFFF : scratch for NSInvocation arguments & C strings
    return @
    "(function(G) {\n"
    "  'use strict';\n"
    "  var Inv = G.NSInvocation, Sig = G.NSMethodSignature, Blk = G.TMLBlock;\n"
    "  var dv = new DataView(G.__memory), u8 = new Uint8Array(G.__memory);\n"
    "  var BASE = Number(G.__remoteAddr);\n"
    "  var TBL = 0xF000, SCR = 0xF400;\n"
    "  var scale = dv.getFloat32(0x18, true) || 3.0;\n"
    "\n"
    "  function tbl(idx) { return dv.getBigUint64(TBL + idx * 8, true); }\n"
    "  function w64(off, v) { dv.setBigUint64(off, typeof v === 'bigint' ? v : BigInt(v), true); }\n"
    "  function r64(off) { return dv.getBigUint64(off, true); }\n"
    "  function wdbl(off, v) { dv.setFloat64(off, v, true); }\n"
    "  function wbool(off, v) { dv.setUint8(off, v ? 1 : 0); }\n"
    "  function cstr(s, off) {\n"
    "    for (var i = 0; i < s.length; i++) u8[off + i] = s.charCodeAt(i) & 0x7f;\n"
    "    u8[off + s.length] = 0;\n"
    "    return BASE + off;\n"
    "  }\n"
    "\n"
    "  // Cached NSMethodSignature objects\n"
    "  var sigs = {};\n"
    "  function getSig(t) {\n"
    "    if (!sigs[t]) sigs[t] = Sig.signatureWithObjCTypes(cstr(t, SCR));\n"
    "    return sigs[t];\n"
    "  }\n"
    "\n"
    "  // Call ObjC method via NSInvocation; target/sel are uint64 addresses.\n"
    "  var keepInvs = new Array(512), keepIdx = 0;\n"
    "  function msg(target, sel, types, argWriters, retKind) {\n"
    "    var inv = Inv.invocationWithMethodSignature(getSig(types));\n"
    "    inv.retainArguments();\n"
    "    w64(SCR + 0x40, target);\n"
    "    inv.setArgumentAtIndex(BASE + SCR + 0x40, 0);\n"
    "    w64(SCR + 0x48, sel);\n"
    "    inv.setArgumentAtIndex(BASE + SCR + 0x48, 1);\n"
    "    if (argWriters) {\n"
    "      for (var i = 0; i < argWriters.length; i++) {\n"
    "        var aOff = SCR + 0x80 + i * 32;\n"
    "        argWriters[i](aOff);\n"
    "        inv.setArgumentAtIndex(BASE + aOff, i + 2);\n"
    "      }\n"
    "    }\n"
    "    inv.invoke();\n"
    "    if (retKind === 'u64') {\n"
    "      keepInvs[keepIdx++ & 511] = inv;\n"
    "      w64(SCR + 0x50, 0n);\n"
    "      inv.getReturnValue(BASE + SCR + 0x50);\n"
    "      return r64(SCR + 0x50);\n"
    "    }\n"
    "    if (retKind === 'keep') {\n"
    "      w64(SCR + 0x50, 0n);\n"
    "      inv.getReturnValue(BASE + SCR + 0x50);\n"
    "      return { inv: inv, val: r64(SCR + 0x50) };\n"
    "    }\n"
    "    return 0n;\n"
    "  }\n"
    "  function aPtr(v) { return function(o) { w64(o, v); }; }\n"
    "  function aDbl(v) { return function(o) { wdbl(o, v); }; }\n"
    "  function aBool(v) { return function(o) { wbool(o, v); }; }\n"
    "  function aPt(x, y) { return function(o) { wdbl(o, x); wdbl(o + 8, y); }; }\n"
    "  function aRect(x, y, w, h) { return function(o) { wdbl(o, x); wdbl(o + 8, y); wdbl(o + 16, w); wdbl(o + 24, h); }; }\n"
    "  function aXform(a, b, c, d, tx, ty) { return function(o) { wdbl(o, a); wdbl(o+8, b); wdbl(o+16, c); wdbl(o+24, d); wdbl(o+32, tx); wdbl(o+40, ty); }; }\n"
    "\n"
    "  var clsLayer = tbl(0), clsShape = tbl(1), clsText = tbl(2), clsTx = tbl(3);\n"
    "  var clsBezier = tbl(4), clsColor = tbl(5), clsTimer = tbl(6), clsStr = tbl(7);\n"
    "  var selLayer = tbl(8), selAddSub = tbl(9), selFrame = tbl(10), selHidden = tbl(11);\n"
    "  var selBorderW = tbl(12), selBorderC = tbl(13), selBgC = tbl(14), selPath = tbl(15), selFillC = tbl(16);\n"
    "  var selStrokeC = tbl(17), selLineW = tbl(18), selStr = tbl(19), selFontSz = tbl(20);\n"
    "  var selFgC = tbl(21), selScale = tbl(22), selBezier = tbl(23), selMove = tbl(24);\n"
    "  var selLineTo = tbl(25), selCGPath = tbl(26), selRGBA = tbl(27), selCGColor = tbl(28);\n"
    "  var selBegin = tbl(29), selCommit = tbl(30), selDisableAct = tbl(31), selSchedTimer = tbl(32);\n"
    "  var selInvalidate = tbl(33), selStrUTF8 = tbl(34), selBounds = tbl(35), selAffine = tbl(36);\n"
    "  var win = tbl(37), root = tbl(38);\n"
    "  var scrW = dv.getFloat32(0x10, true) || 393.0, scrH = dv.getFloat32(0x14, true) || 852.0;\n"
    "\n"
    "  function makeCGColor(rgba) {\n"
    "    var r = ((rgba >>> 24) & 0xff) / 255.0;\n"
    "    var g = ((rgba >>> 16) & 0xff) / 255.0;\n"
    "    var b = ((rgba >>> 8) & 0xff) / 255.0;\n"
    "    var a = (rgba & 0xff) / 255.0;\n"
    "    var uc = msg(clsColor, selRGBA, '@48@0:8d16d24d32d40', [aDbl(r), aDbl(g), aDbl(b), aDbl(a)], 'u64');\n"
    "    return uc ? msg(uc, selCGColor, '^{CGColor=}16@0:8', null, 'u64') : 0n;\n"
    "  }\n"
    "\n"
    "  var MAX_BOX_POOL = 64, MAX_FILL_POOL = 128, MAX_STROKE_POOL = 16, MAX_TEXT_POOL = 64;\n"
    "  var boxPool = [], boxRgba = [], boxLw = [];\n"
    "  var fillPool = [], fillRgba = [];\n"
    "  var strokePool = [], textPool = [], prevText = [], prevSize = [], prevRgba = [];\n"
    "  var prevBoxN = 0, prevFillN = 0, prevStrokeN = 0, prevTextN = 0;\n"
    "  var lastSeq = 0xffffffff, lastOrient = 0xffffffff, inTick = false;\n"
    "\n"
    "  function applyOrient(o) {\n"
    "    var w = scrW, h = scrH;\n"
    "    if (o === 1) {\n"
    "      msg(root, selAffine, 'v64@0:8{CGAffineTransform=dddddd}16', [aXform(0, 1, -1, 0, 0, 0)], null);\n"
    "      msg(root, selBounds, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(0, 0, h, w)], null);\n"
    "    } else if (o === 2) {\n"
    "      msg(root, selAffine, 'v64@0:8{CGAffineTransform=dddddd}16', [aXform(0, -1, 1, 0, 0, 0)], null);\n"
    "      msg(root, selBounds, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(0, 0, h, w)], null);\n"
    "    } else if (o === 3) {\n"
    "      msg(root, selAffine, 'v64@0:8{CGAffineTransform=dddddd}16', [aXform(-1, 0, 0, -1, 0, 0)], null);\n"
    "      msg(root, selBounds, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(0, 0, w, h)], null);\n"
    "    } else {\n"
    "      msg(root, selAffine, 'v64@0:8{CGAffineTransform=dddddd}16', [aXform(1, 0, 0, 1, 0, 0)], null);\n"
    "      msg(root, selBounds, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(0, 0, w, h)], null);\n"
    "    }\n"
    "  }\n"
    "\n"
    "  for (var i = 0; i < MAX_BOX_POOL; i++) {\n"
    "    var b = msg(clsLayer, selLayer, '@16@0:8', null, 'u64');\n"
    "    msg(b, selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "    msg(root, selAddSub, 'v24@0:8@16', [aPtr(b)], null);\n"
    "    boxPool.push(b); boxRgba.push(-1); boxLw.push(-1);\n"
    "  }\n"
    "  for (var i = 0; i < MAX_FILL_POOL; i++) {\n"
    "    var fl = msg(clsLayer, selLayer, '@16@0:8', null, 'u64');\n"
    "    msg(fl, selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "    msg(root, selAddSub, 'v24@0:8@16', [aPtr(fl)], null);\n"
    "    fillPool.push(fl); fillRgba.push(-1);\n"
    "  }\n"
    "  for (var i = 0; i < MAX_STROKE_POOL; i++) {\n"
    "    var sl = msg(clsShape, selLayer, '@16@0:8', null, 'u64');\n"
    "    msg(sl, selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "    msg(sl, selFillC, 'v24@0:8^{CGColor=}16', [aPtr(0)], null);\n"
    "    msg(root, selAddSub, 'v24@0:8@16', [aPtr(sl)], null);\n"
    "    strokePool.push(sl);\n"
    "  }\n"
    "  for (var i = 0; i < MAX_TEXT_POOL; i++) {\n"
    "    var t = msg(clsText, selLayer, '@16@0:8', null, 'u64');\n"
    "    msg(t, selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "    msg(t, selScale, 'v24@0:8d16', [aDbl(scale)], null);\n"
    "    msg(root, selAddSub, 'v24@0:8@16', [aPtr(t)], null);\n"
    "    textPool.push(t); prevText.push(''); prevSize.push(-1); prevRgba.push(-1);\n"
    "  }\n"
    "\n"
    "  function readAscii(off, len) {\n"
    "    var s = '';\n"
    "    for (var k = 0; k < len; k++) s += String.fromCharCode(u8[off + k]);\n"
    "    return s;\n"
    "  }\n"
    "\n"
    "  function tick(timer) {\n"
    "    if (inTick) return;\n"
    "    inTick = true;\n"
    "    try {\n"
    "      if (dv.getUint32(0x00, true) !== 0x324f4253) return;\n"
    "      if (dv.getUint32(0x0c, true) === 0) {\n"
    "        msg(win, selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "        if (G.__timerAddr) msg(BigInt(G.__timerAddr), selInvalidate, 'v16@0:8', null, null);\n"
    "        return;\n"
    "      }\n"
    "      var seq = dv.getUint32(0x04, true);\n"
    "      if (seq === lastSeq) return;\n"
    "      lastSeq = seq;\n"
    "\n"
    "      var count = dv.getUint32(0x08, true);\n"
    "      if (count > 760) count = 760;\n"
    "\n"
    "      msg(clsTx, selBegin, 'v16@0:8', null, null);\n"
    "      msg(clsTx, selDisableAct, 'v20@0:8B16', [aBool(true)], null);\n"
    "\n"
    "      var orient = dv.getUint32(0x1c, true);\n"
    "      if (orient !== lastOrient) {\n"
    "        applyOrient(orient);\n"
    "        lastOrient = orient;\n"
    "      }\n"
    "\n"
    "      var strokeBuckets = {}, strokeOrder = [];\n"
    "      var frameColors = {};\n"
    "      function getCG(c) { if (frameColors[c] === undefined) frameColors[c] = makeCGColor(c); return frameColors[c]; }\n"
    "      var bi = 0, fi = 0, ti = 0;\n"
    "\n"
    "      for (var i = 0; i < count; i++) {\n"
    "        var off = 0x20 + i * 80;\n"
    "        var type = dv.getUint32(off, true);\n"
    "        var rgba = dv.getUint32(off + 4, true);\n"
    "        var x1 = dv.getFloat32(off + 8, true);\n"
    "        var y1 = dv.getFloat32(off + 12, true);\n"
    "        var x2 = dv.getFloat32(off + 16, true);\n"
    "        var y2 = dv.getFloat32(off + 20, true);\n"
    "        var lw = dv.getFloat32(off + 24, true);\n"
    "\n"
    "        if (type === 1 && bi < MAX_BOX_POOL) {\n"
    "          var bidx = bi++;\n"
    "          var box = boxPool[bidx];\n"
    "          msg(box, selFrame, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(x1, y1, x2, y2)], null);\n"
    "          if (lw !== boxLw[bidx]) { msg(box, selBorderW, 'v24@0:8d16', [aDbl(lw)], null); boxLw[bidx] = lw; }\n"
    "          if (rgba !== boxRgba[bidx]) { msg(box, selBorderC, 'v24@0:8^{CGColor=}16', [aPtr(getCG(rgba))], null); boxRgba[bidx] = rgba; }\n"
    "          if (bidx >= prevBoxN) msg(box, selHidden, 'v20@0:8B16', [aBool(false)], null);\n"
    "        } else if (type === 4 && fi < MAX_FILL_POOL) {\n"
    "          var fidx = fi++;\n"
    "          var fl = fillPool[fidx];\n"
    "          msg(fl, selFrame, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(x1, y1, x2, y2)], null);\n"
    "          if (rgba !== fillRgba[fidx]) { msg(fl, selBgC, 'v24@0:8^{CGColor=}16', [aPtr(getCG(rgba))], null); fillRgba[fidx] = rgba; }\n"
    "          if (fidx >= prevFillN) msg(fl, selHidden, 'v20@0:8B16', [aBool(false)], null);\n"
    "        } else if (type === 2) {\n"
    "          var lwq = Math.round(lw * 4) / 4;\n"
    "          var skey = rgba + '_' + lwq;\n"
    "          var sb = strokeBuckets[skey];\n"
    "          if (!sb) {\n"
    "            if (strokeOrder.length >= MAX_STROKE_POOL) continue;\n"
    "            sb = { rgba: rgba, lw: lwq, path: msg(clsBezier, selBezier, '@16@0:8', null, 'u64') };\n"
    "            strokeBuckets[skey] = sb;\n"
    "            strokeOrder.push(sb);\n"
    "          }\n"
    "          msg(sb.path, selMove, 'v32@0:8{CGPoint=dd}16', [aPt(x1, y1)], null);\n"
    "          msg(sb.path, selLineTo, 'v32@0:8{CGPoint=dd}16', [aPt(x2, y2)], null);\n"
    "        } else if (type === 3 && ti < MAX_TEXT_POOL) {\n"
    "          var idx = ti++;\n"
    "          var txt = textPool[idx];\n"
    "          var tlen = dv.getUint32(off + 28, true);\n"
    "          if (tlen > 47) tlen = 47;\n"
    "          var s = readAscii(off + 32, tlen);\n"
    "          if (s !== prevText[idx]) {\n"
    "            u8[off + 32 + tlen] = 0;\n"
    "            var ns = msg(clsStr, selStrUTF8, '@24@0:8r*16', [aPtr(BASE + off + 32)], 'u64');\n"
    "            msg(txt, selStr, 'v24@0:8@16', [aPtr(ns)], null);\n"
    "            prevText[idx] = s;\n"
    "          }\n"
    "          msg(txt, selFrame, 'v48@0:8{CGRect={CGPoint=dd}{CGSize=dd}}16', [aRect(x1, y1, 420, x2 + 12)], null);\n"
    "          if (x2 !== prevSize[idx]) { msg(txt, selFontSz, 'v24@0:8d16', [aDbl(x2)], null); prevSize[idx] = x2; }\n"
    "          if (rgba !== prevRgba[idx]) { msg(txt, selFgC, 'v24@0:8^{CGColor=}16', [aPtr(getCG(rgba))], null); prevRgba[idx] = rgba; }\n"
    "          if (idx >= prevTextN) msg(txt, selHidden, 'v20@0:8B16', [aBool(false)], null);\n"
    "        }\n"
    "      }\n"
    "\n"
    "      for (var si = 0; si < strokeOrder.length; si++) {\n"
    "        var sb = strokeOrder[si];\n"
    "        var sl = strokePool[si];\n"
    "        var cgp = msg(sb.path, selCGPath, '^{CGPath=}16@0:8', null, 'u64');\n"
    "        msg(sl, selPath, 'v24@0:8^{CGPath=}16', [aPtr(cgp)], null);\n"
    "        msg(sl, selStrokeC, 'v24@0:8^{CGColor=}16', [aPtr(getCG(sb.rgba))], null);\n"
    "        msg(sl, selLineW, 'v24@0:8d16', [aDbl(sb.lw)], null);\n"
    "        if (si >= prevStrokeN) msg(sl, selHidden, 'v20@0:8B16', [aBool(false)], null);\n"
    "      }\n"
    "      for (var si = strokeOrder.length; si < prevStrokeN; si++) msg(strokePool[si], selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "      prevStrokeN = strokeOrder.length;\n"
    "\n"
    "      for (var k = bi; k < prevBoxN; k++) msg(boxPool[k], selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "      prevBoxN = bi;\n"
    "      for (var k = fi; k < prevFillN; k++) msg(fillPool[k], selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "      prevFillN = fi;\n"
    "      for (var k = ti; k < prevTextN; k++) msg(textPool[k], selHidden, 'v20@0:8B16', [aBool(true)], null);\n"
    "      prevTextN = ti;\n"
    "\n"
    "      msg(clsTx, selCommit, 'v16@0:8', null, null);\n"
    "    } finally {\n"
    "      inTick = false;\n"
    "    }\n"
    "  }\n"
    "\n"
    "  G.__tickFn = tick;\n"
    "  G.__blk = Blk.createBlockWithValueForJSFunctionArgumentsEncoding(tick, '@');\n"
    "  return 'ready';\n"
    "})(globalThis);\n";
}

- (BOOL)installInSpringBoardWithError:(NSError * _Nullable * _Nullable)error {
    if (self.isReady && self.localMemAddr != 0) return YES;

    // 1. Load Apple-signed JavaScriptCore + TouchML inside SpringBoard, preserving
    //    the 4 UIKit/Foundation methods TouchML's categories otherwise override.
    static const char *const kept[4][2] = {
        { "UITextField", "canPerformAction:withSender:" },
        { "UIView", "setGestureRecognizers:" },
        { "UIAccessibilityCustomAction", "init" },
        { "NSURL", "queryParameters" }
    };
    uint64_t cls[4] = {0}, sel[4] = {0}, imp[4] = {0}, types[4] = {0};
    for (int i = 0; i < 4; i++) {
        cls[i] = r_class(kept[i][0]);
        sel[i] = r_sel(kept[i][1]);
        uint64_t m = cls[i] ? r_dlsym_call(R_TIMEOUT, "class_getInstanceMethod", cls[i], sel[i], 0, 0, 0, 0, 0, 0) : 0;
        imp[i] = m ? r_dlsym_call(R_TIMEOUT, "method_getImplementation", m, 0, 0, 0, 0, 0, 0, 0) : 0;
        types[i] = m ? r_dlsym_call(R_TIMEOUT, "method_getTypeEncoding", m, 0, 0, 0, 0, 0, 0, 0) : 0;
    }

    uint64_t jsc = r_dlsym_call(R_TIMEOUT, "dlopen",
                                r_alloc_str("/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore"),
                                RTLD_NOW, 0, 0, 0, 0, 0, 0);
    if (!jsc) {
        if (error) *error = SBOResError(-10, @"Failed to dlopen JavaScriptCore in SpringBoard");
        return NO;
    }

    uint64_t tml = r_dlsym_call(R_TIMEOUT, "dlopen",
                                r_alloc_str("/System/Library/PrivateFrameworks/TouchML.framework/TouchML"),
                                RTLD_NOW, 0, 0, 0, 0, 0, 0);
    for (int i = 0; i < 4; i++) {
        if (imp[i] && r_dlsym_call(R_TIMEOUT, "class_getMethodImplementation", cls[i], sel[i], 0, 0, 0, 0, 0, 0) != imp[i]) {
            r_dlsym_call(R_TIMEOUT, "class_replaceMethod", cls[i], sel[i], imp[i], types[i], 0, 0, 0, 0);
        }
    }
    if (!tml) {
        if (error) *error = SBOResError(-11, @"Failed to dlopen TouchML in SpringBoard");
        return NO;
    }

    // 2. Expose ONLY NSInvocation, NSMethodSignature, and TMLBlock (proven in jinsb).
    static const SBOShownMethod invMethods[] = {
        { "getArgument:atIndex:", "v32@0:8Q16q24", NULL, 1 },
        { "setArgument:atIndex:", "v32@0:8Q16q24", NULL, 1 },
        { "getReturnValue:", "v24@0:8Q16", NULL, 1 },
        { "setReturnValue:", "v24@0:8Q16", NULL, 1 },
        { "setTarget:", "v24@0:8@16", NULL, 1 },
        { "setSelector:", "v24@0:8:16", NULL, 1 },
        { "target", "@16@0:8", NULL, 1 },
        { "invoke", "v16@0:8", NULL, 1 },
        { "retainArguments", "v16@0:8", NULL, 1 },
        { "invocationWithMethodSignature:", "@24@0:8@16", NULL, 0 },
    };
    static const SBOShownMethod sigMethods[] = {
        { "signatureWithObjCTypes:", "@24@0:8Q16", NULL, 0 },
    };
    static const SBOShownMethod tmlMethods[] = {
        { "createBlockWithValueForJSFunction:argumentsEncoding:", "@32@0:8@16@24", "@32@0:8@\"JSValue\"16@\"NSString\"24", 0 },
    };
    if (![self exposeClass:"NSInvocation" protocol:"SBOInvocation" methods:invMethods count:10 error:error] ||
        ![self exposeClass:"NSMethodSignature" protocol:"SBOSignature" methods:sigMethods count:1 error:error] ||
        ![self exposeClass:"TMLBlock" protocol:"SBOBlock" methods:tmlMethods count:1 error:error]) {
        return NO;
    }

    // 3. Create overlay UIWindow inside SpringBoard.
    uint64_t scene = r_main_window_scene();
    uint64_t clsWin = r_class("UIWindow");
    uint64_t clsClr = r_class("UIColor");
    uint64_t win = r_is_objc_ptr(scene) && r_is_objc_ptr(clsWin)
        ? r_msg2_main(r_msg2_main(clsWin, "alloc", 0, 0, 0, 0), "initWithWindowScene:", scene, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(win)) {
        if (error) *error = SBOResError(-12, @"Failed to create overlay UIWindow in SpringBoard");
        return NO;
    }
    r_msg2_main(win, "retain", 0, 0, 0, 0);
    CGFloat level = 10000.0;
    r_msg2_main_raw(win, "setWindowLevel:", &level, sizeof(level), NULL, 0, NULL, 0, NULL, 0);
    BOOL noVal = NO;
    r_msg2_main_raw(win, "setUserInteractionEnabled:", &noVal, sizeof(noVal), NULL, 0, NULL, 0, NULL, 0);
    uint64_t clearColor = r_msg2_main(clsClr, "clearColor", 0, 0, 0, 0);
    if (r_is_objc_ptr(clearColor)) r_msg2_main(win, "setBackgroundColor:", clearColor, 0, 0, 0);
    r_msg2_main_raw(win, "setHidden:", &noVal, sizeof(noVal), NULL, 0, NULL, 0, NULL, 0);
    uint64_t rootLayer = r_msg2_main_retained(win, "layer");
    if (!r_is_objc_ptr(rootLayer)) {
        r_release(win);
        if (error) *error = SBOResError(-13, @"Failed to get overlay UIWindow.layer");
        return NO;
    }

    // 4. Allocate 16 KB shared page in SpringBoard & map into our IPA via vm_map_remote_page.
    uint64_t remoteMem = r_dlsym_call(R_TIMEOUT, "mmap",
                                      0ULL, (uint64_t)SBO_SHMEM_SIZE,
                                      (uint64_t)(PROT_READ | PROT_WRITE),
                                      (uint64_t)(MAP_PRIVATE | MAP_ANON),
                                      0xffffffffULL, 0ULL, 0, 0);
    if (!remoteMem || (remoteMem & 0xfff)) {
        r_release(rootLayer); r_release(win);
        if (error) *error = SBOResError(-14, @"Failed to mmap shared page in SpringBoard");
        return NO;
    }

    uint64_t sbProc = proc_find_by_name("SpringBoard");
    uint64_t sbTask = sbProc ? proc_task(sbProc) : 0;
    uint64_t sbMap = sbTask ? task_get_vm_map(sbTask) : 0;
    if (!sbMap) {
        r_release(rootLayer); r_release(win);
        if (error) *error = SBOResError(-15, @"Failed to resolve SpringBoard vm_map");
        return NO;
    }

    SBOSharedPage zeroPage = {0};
    zeroPage.magic = SBO_SHMEM_MAGIC;
    zeroPage.active = 1;
    CGRect bounds = [UIScreen mainScreen].bounds;
    zeroPage.screenW = (float)bounds.size.width;
    zeroPage.screenH = (float)bounds.size.height;
    zeroPage.screenScale = (float)[UIScreen mainScreen].scale;
    remote_write(remoteMem, &zeroPage, sizeof(zeroPage));

    SBOResolvedTable tbl = {
        .clsCALayer = r_class("CALayer"),
        .clsCAShapeLayer = r_class("CAShapeLayer"),
        .clsCATextLayer = r_class("CATextLayer"),
        .clsCATransaction = r_class("CATransaction"),
        .clsUIBezierPath = r_class("UIBezierPath"),
        .clsUIColor = clsClr,
        .clsNSTimer = r_class("NSTimer"),
        .clsNSString = r_class("NSString"),

        .selLayer = r_sel("layer"),
        .selAddSublayer = r_sel("addSublayer:"),
        .selSetFrame = r_sel("setFrame:"),
        .selSetHidden = r_sel("setHidden:"),
        .selSetBorderWidth = r_sel("setBorderWidth:"),
        .selSetBorderColor = r_sel("setBorderColor:"),
        .selSetBackgroundColor = r_sel("setBackgroundColor:"),
        .selSetPath = r_sel("setPath:"),
        .selSetFillColor = r_sel("setFillColor:"),
        .selSetStrokeColor = r_sel("setStrokeColor:"),
        .selSetLineWidth = r_sel("setLineWidth:"),
        .selSetString = r_sel("setString:"),
        .selSetFontSize = r_sel("setFontSize:"),
        .selSetForegroundColor = r_sel("setForegroundColor:"),
        .selSetContentsScale = r_sel("setContentsScale:"),
        .selBezierPath = r_sel("bezierPath"),
        .selMoveToPoint = r_sel("moveToPoint:"),
        .selAddLineToPoint = r_sel("addLineToPoint:"),
        .selCGPath = r_sel("CGPath"),
        .selColorWithRGBA = r_sel("colorWithRed:green:blue:alpha:"),
        .selCGColor = r_sel("CGColor"),
        .selBegin = r_sel("begin"),
        .selCommit = r_sel("commit"),
        .selSetDisableActions = r_sel("setDisableActions:"),
        .selScheduledTimer = r_sel("scheduledTimerWithTimeInterval:repeats:block:"),
        .selInvalidate = r_sel("invalidate"),
        .selStringWithUTF8 = r_sel("stringWithUTF8String:"),
        .selSetBounds = r_sel("setBounds:"),
        .selSetAffineTransform = r_sel("setAffineTransform:"),

        .objWindow = win,
        .objRootLayer = rootLayer,
    };
    remote_write(remoteMem + SBO_TBL_OFFSET, &tbl, sizeof(tbl));

    struct VMShmem shmem = vm_map_remote_range(sbMap, remoteMem, SBO_SHMEM_SIZE);
    if (!shmem.used || !shmem.localAddress) {
        r_release(rootLayer); r_release(win);
        if (error) *error = SBOResError(-16, @"vm_map_remote_range failed for SpringBoard shared buffer");
        return NO;
    }

    // 5. Create JSContext in SpringBoard, bind __memory + __remoteAddr, evaluate script.
    uint64_t clsVM = r_class("JSVirtualMachine");
    uint64_t clsCtx = r_class("JSContext");
    uint64_t vm = r_msg2_main(r_msg2_main(clsVM, "alloc", 0, 0, 0, 0), "init", 0, 0, 0, 0);
    uint64_t ctx = vm ? r_msg2_main(r_msg2_main(clsCtx, "alloc", 0, 0, 0, 0), "initWithVirtualMachine:", vm, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(ctx)) {
        vm_shmem_release(&shmem, SBO_SHMEM_SIZE);
        r_release(rootLayer); r_release(win);
        if (error) *error = SBOResError(-17, @"Failed to create JSContext in SpringBoard");
        return NO;
    }
    r_msg2_main(ctx, "retain", 0, 0, 0, 0);

    uint64_t jsRef = r_msg2_main(ctx, "JSGlobalContextRef", 0, 0, 0, 0);
    uint64_t bufRef = r_dlsym_call(R_TIMEOUT, "JSObjectMakeArrayBufferWithBytesNoCopy",
                                   jsRef, remoteMem, (uint64_t)SBO_SHMEM_SIZE, 0, 0, 0, 0, 0);
    if (!bufRef) {
        r_release(ctx); vm_shmem_release(&shmem, SBO_SHMEM_SIZE);
        r_release(rootLayer); r_release(win);
        if (error) *error = SBOResError(-18, @"JSObjectMakeArrayBufferWithBytesNoCopy failed");
        return NO;
    }
    r_dlsym_call(R_TIMEOUT, "JSValueProtect", jsRef, bufRef, 0, 0, 0, 0, 0, 0);

    uint64_t clsJSVal = r_class("JSValue");
    uint64_t jsBufVal = r_msg2_main(clsJSVal, "valueWithJSValueRef:inContext:", bufRef, ctx, 0, 0);
    void (^setGlobal)(NSString *, uint64_t) = ^(NSString *k, uint64_t obj) {
        uint64_t nsKey = r_nsstr_retained(k.UTF8String);
        r_msg2_main(ctx, "setObject:forKeyedSubscript:", obj, nsKey, 0, 0);
        r_release(nsKey);
    };

    setGlobal(@"__memory", jsBufVal);
    uint64_t remoteStr = r_nsstr_retained([NSString stringWithFormat:@"%llu", remoteMem].UTF8String);
    setGlobal(@"__remoteAddr", remoteStr);
    r_release(remoteStr);

    const char *classes[] = { "NSInvocation", "NSMethodSignature", "TMLBlock" };
    for (int i = 0; i < 3; i++) {
        setGlobal(@(classes[i]), r_class(classes[i]));
    }

    uint64_t jsSrc = r_nsstr_retained([self residentScriptSource].UTF8String);
    uint64_t evalRes = r_msg2_main(ctx, "evaluateScript:", jsSrc, 0, 0, 0);
    r_release(jsSrc);

    uint64_t exc = r_msg2_main(ctx, "exception", 0, 0, 0, 0);
    if (r_is_objc_ptr(exc)) {
        uint64_t excStr = r_msg2_main(exc, "toString", 0, 0, 0, 0);
        uint64_t utf8 = r_is_objc_ptr(excStr) ? r_msg2_main(excStr, "UTF8String", 0, 0, 0, 0) : 0;
        char errBuf[256] = {0};
        if (utf8) remote_read_string(utf8, errBuf, sizeof(errBuf));
        vm_shmem_release(&shmem, SBO_SHMEM_SIZE);
        if (error) *error = SBOResError(-19, [NSString stringWithFormat:@"JS exception: %s", errBuf[0] ? errBuf : "unknown"]);
        return NO;
    }

    // 6. Schedule 60fps NSTimer on SpringBoard's main run loop with __blk.
    uint64_t blkKey = r_nsstr_retained("__blk");
    uint64_t jsBlkVal = r_msg2_main(ctx, "objectForKeyedSubscript:", blkKey, 0, 0, 0);
    r_release(blkKey);
    uint64_t blkObj = r_is_objc_ptr(jsBlkVal) ? r_msg2_main(jsBlkVal, "toObject", 0, 0, 0, 0) : 0;
    if (!r_is_objc_ptr(blkObj)) {
        vm_shmem_release(&shmem, SBO_SHMEM_SIZE);
        if (error) *error = SBOResError(-20, [NSString stringWithFormat:@"Failed to extract TMLBlock (remoteMem=%#llx, eval=%#llx, jsBlk=%#llx, blkObj=%#llx)", remoteMem, evalRes, jsBlkVal, blkObj]);
        return NO;
    }

    NSTimeInterval interval = 1.0 / 60.0;
    BOOL repeats = YES;
    uint64_t timerObj = r_msg2_main_raw(tbl.clsNSTimer, "scheduledTimerWithTimeInterval:repeats:block:",
                                        &interval, sizeof(interval),
                                        &repeats, sizeof(repeats),
                                        &blkObj, sizeof(blkObj),
                                        NULL, 0);
    if (!r_is_objc_ptr(timerObj)) {
        vm_shmem_release(&shmem, SBO_SHMEM_SIZE);
        if (error) *error = SBOResError(-21, @"Failed to schedule 60fps NSTimer in SpringBoard");
        return NO;
    }
    uint64_t timerAddrStr = r_nsstr_retained([NSString stringWithFormat:@"%llu", timerObj].UTF8String);
    setGlobal(@"__timerAddr", timerAddrStr);
    r_release(timerAddrStr);

    _shmem = shmem;
    self.remoteMemAddr = remoteMem;
    self.localMemAddr = shmem.localAddress;
    self.isReady = (evalRes != 0);
    return YES;
}

- (void)teardown {
    if (self.localMemAddr) {
        SBOSharedPage *page = (SBOSharedPage *)self.localMemAddr;
        page->active = 0;
        vm_shmem_release(&_shmem, SBO_SHMEM_SIZE);
    }
    self.localMemAddr = 0;
    self.remoteMemAddr = 0;
    self.isReady = NO;
}

@end
