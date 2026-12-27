#!/usr/bin/env bash
# Build an unsigned arm64e Terminus.app and pack it into an IPA.
#
# Usage:
#   ./scripts/build-unsigned.sh
#
# Optional environment:
#   KERNELCACHE_IM4P=/path/to/kernelcache.im4p  bundle an exact-build kernelcache
#                                               into the app as
#                                               kernelcache.ipad14,5-24A446 so the
#                                               resolver works without network.
#   BUNDLE_KERNELCACHE=0                        never bundle, even if a file is
#                                               present under kernelcache/.
#
# Output: build/Terminus-unsigned.ipa
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
OUT="$BUILD/out"
PROFILE_ID="ipad14,5-24A446"
BUNDLED_NAME="kernelcache.$PROFILE_ID"

rm -rf "$OUT" "$BUILD/ipa" "$BUILD/Terminus-unsigned.ipa"
mkdir -p "$OUT" "$BUILD/ipa"

# In CI, pick the newest installed Xcode; the project targets iOS 27.0.
if [ "${CI:-}" = "true" ] && [ -d /Applications ]; then
    newest="$(ls -d /Applications/Xcode*.app 2>/dev/null | sort -V | tail -n 1 || true)"
    if [ -n "$newest" ]; then
        sudo xcode-select -s "$newest/Contents/Developer"
    fi
fi
xcodebuild -version

xcodebuild -project "$ROOT/Terminus.xcodeproj" \
    -target Terminus \
    -configuration Release \
    -sdk iphoneos \
    ARCHS=arm64e \
    ONLY_ACTIVE_ARCH=NO \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY="" \
    DEVELOPMENT_TEAM="" \
    CONFIGURATION_BUILD_DIR="$OUT" \
    build

APP="$OUT/Terminus.app"
test -x "$APP/Terminus"
for tpl in read_template.hwx write_max_template.hwx write_exact6_template.hwx \
           zero_template.hwx zero_h18_template.hwx read_h12_template.hwx zero_h12_template.hwx; do
    test -f "$APP/$tpl" || { echo "missing resource: $tpl" >&2; exit 1; }
done

# Optional offline kernelcache. Without it the app downloads the exact
# machine/build image at first run (libgrabkernel2 -> api.appledb.dev).
KC="${KERNELCACHE_IM4P:-}"
if [ -z "$KC" ] && [ -f "$ROOT/kernelcache/$PROFILE_ID.im4p" ] && [ "${BUNDLE_KERNELCACHE:-1}" != "0" ]; then
    KC="$ROOT/kernelcache/$PROFILE_ID.im4p"
fi
if [ -n "$KC" ]; then
    test -f "$KC" || { echo "KERNELCACHE_IM4P not found: $KC" >&2; exit 1; }
    cp "$KC" "$APP/$BUNDLED_NAME"
    echo "bundled kernelcache: $BUNDLED_NAME ($(wc -c < "$KC" | tr -d ' ') bytes)"
else
    echo "note: kernelcache not bundled; first run needs network access"
fi

mv "$APP" "$BUILD/ipa/Terminus.app"
mkdir -p "$BUILD/ipa/Payload"
mv "$BUILD/ipa/Terminus.app" "$BUILD/ipa/Payload/Terminus.app"
(cd "$BUILD/ipa" && zip -qry "$BUILD/Terminus-unsigned.ipa" Payload)
rm -rf "$BUILD/ipa"
echo "built $BUILD/Terminus-unsigned.ipa"
ls -lh "$BUILD/Terminus-unsigned.ipa"
