#!/usr/bin/env bash
# Build an unsigned arm64e Terminus.app and pack it into an IPA.
#
# Usage:
#   ./scripts/build-unsigned.sh
#
# Optional environment:
#   KERNELCACHE_IM4P=/path/to/kernelcache.im4p  bundle an exact-build kernelcache
#                                               into the app for both iPad14,5
#                                               and iPad14,6 (shared image) so
#                                               the resolver works without network.
#   BUNDLE_KERNELCACHE=0                        never bundle, even if a file is
#                                               present under kernelcache/.
#
# Output: build/Terminus-unsigned.ipa
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
OUT="$BUILD/out"
PROFILE_ID="ipad14,5-24A446"
PROFILE_IDS=("ipad14,5-24A446" "ipad14,6-24A446")

rm -rf "$OUT" "$BUILD/ipa" "$BUILD/Terminus-unsigned.ipa"
mkdir -p "$OUT" "$BUILD/ipa"

# The active Xcode (xcode-select) is used. Override with XCODE_APP=/Applications/Xcode_27.1.app
# or DEVELOPER_DIR=/Applications/Xcode_27.1.app/Contents/Developer.
if [ -n "${XCODE_APP:-}" ]; then
    export DEVELOPER_DIR="$XCODE_APP/Contents/Developer"
fi
xcodebuild -version
xcodebuild -showsdks | grep -E 'iphoneos[0-9]' || true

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
    for id in "${PROFILE_IDS[@]}"; do
        cp "$KC" "$APP/kernelcache.$id"
        echo "bundled kernelcache: kernelcache.$id ($(wc -c < "$KC" | tr -d ' ') bytes)"
    done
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
