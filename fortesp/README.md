# Terminus SpringBoard Overlay

A standalone iOS overlay starter project built on **Terminus** (`iOS 27.0 – 27.2.1`, `arm64e`) that creates a transparent, pass-through `UIWindow` on `SpringBoard` and renders **boxes, filled rects, lines, and text** at **60fps** over shared memory with zero `RemoteCall`s per frame.

> **Need external process memory R/W?**
> Check out **[Terminus-External-Memory-RW-IOS](https://github.com/ankitrawatgit/Terminus-External-Memory-RW-IOS)** (`mach_vm_read` / `mach_vm_write` via `VMShmem` + `KRW`). When combined in one app, both share the same `kernel_session` (only initialize KRW once).

[![Views](https://hits.sh/github.com/ankitrawatgit/Terminus-SpringBoard-Overlay-IOS.svg?label=views&color=3A56D4)](https://github.com/ankitrawatgit/Terminus-SpringBoard-Overlay-IOS)
## Preview

<img src="IMG.PNG" width="320" alt="TerminusSpringBoardOverlay Preview">

## How It Works

1. **Attach once:** Initializes KRW + background keepalive (`CMIKeepAlive`), maps a `64 KB` shared-memory buffer (`SBOSharedPage`) into `SpringBoard`, starts a 60fps resident `NSTimer` (`JavaScriptCore` + `TouchML`), and closes `RemoteCall` immediately.
2. **Draw over shared memory:** Your app writes `SBODrawCmd` entries directly into `SBOSharedPage` and increments `seq`.
3. **Orientation support:** Supports portrait and landscape transforms (`SBOOrientation`) so coordinates and text stay upright in any orientation.

## API (`SBOOverlayController`)

Import `Overlay/SBOOverlayController.h` and `Overlay/SBOSharedMemory.h`:

```objc
SBOOverlayController *overlay = [SBOOverlayController sharedController];
NSError *err = nil;

[overlay startSessionWithError:&err];
overlay.orientation = SBOOrientationLandscapeLeft; // or SBOOrientationPortrait / LandscapeRight
CGSize canvas = overlay.activeScreenSize;

// Quick single-draw helpers (call clearAll first when redrawing in a loop):
[overlay clearAll];
[overlay drawBoxAtRect:CGRectMake(100, 120, 140, 180)
           strokeColor:[UIColor greenColor]
             lineWidth:2.0
                 error:&err];

// Recommended for 60fps loops (1 atomic commit per frame, no clearAll needed):
SBODrawCmd cmds[SBO_MAX_COMMANDS];
uint32_t idx = 0;
SBOPushBox(cmds, &idx, 100, 120, 140, 180, 0x34C759FFu, 1.5f);
SBOPushFillRect(cmds, &idx, 100, 304, 140, 4, 0x34C759FFu);
SBOPushLine(cmds, &idx, canvas.width * 0.5f, 0, 170, 120, 0x00FFFFFFu, 1.0f);
SBOPushText(cmds, &idx, 100, 104, 12.0f, 0xFFD60AFFu, "Node 01");
[overlay submitCommands:cmds count:idx error:nil];
```

- `startSessionWithError:` — Attach overlay window to `SpringBoard` and start the 60fps renderer
- `clearAll` — Clear all drawn primitives (keeps overlay and KRW active)
- `stopSession` — Hide overlay window, stop resident timer, and release shared memory (KRW itself is cleanly shut down via `kernel_session_shutdown()` on app termination / disconnect in `AppDelegate` & `SceneDelegate`)
- `orientation` / `activeScreenSize` — Set `SBOOrientation` (`Portrait=0`, `LandscapeLeft=1`, `LandscapeRight=2`, `UpsideDown=3`) and read logical canvas dimensions
- `drawBoxAtRect:strokeColor:lineWidth:error:` — Draw a rectangle outline
- `drawFillRect:color:error:` — Draw a filled rectangle
- `drawLineFrom:to:color:lineWidth:error:` — Draw a line between two points
- `drawText:atPoint:fontSize:color:error:` — Draw a UTF-8 text label (up to `47` bytes)
- `submitCommands:count:error:` — Push an array of `SBODrawCmd` structs (max `760`) in one atomic frame update
- `SBOPushBox` / `SBOPushFillRect` / `SBOPushLine` / `SBOPushText` — Inline C helpers in `SBOSharedMemory.h` to build `SBODrawCmd` arrays cleanly without allocations

## Testing: Building & Packaging (`.ipa`)

```sh
xcodebuild \
  -project TerminusSpringBoardOverlay.xcodeproj \
  -scheme TerminusSpringBoardOverlay \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO \
  -derivedDataPath /tmp/SBO_DD \
  build

mkdir -p build Payload
cp -R /tmp/SBO_DD/Build/Products/Release-iphoneos/TerminusSpringBoardOverlay.app Payload/
zip -qry build/TerminusSpringBoardOverlay.ipa Payload
rm -rf Payload
```

## Notes

- **Supported targets:** Built for `iOS 27.0 – 27.2.1` (`arm64e`). Always sign the `.ipa` with a valid cert/provisioning profile for your device; running KRW on an unsupported build may panic or reboot.
- **Clean exit:** Use `stop` (`stopSession`) before closing, and avoid force-killing the app while KRW is active (`kernel_session_shutdown()` runs automatically on normal exit/disconnect).

## Credits & Licenses

- **Terminus** (`https://github.com/Revealer-team/Terminus`) — **GPL-3.0**
- **Cyanide-terminus** (`https://github.com/kolbicz/Cyanide-terminus`) — **AGPL-3.0** / **GPL-3.0**
