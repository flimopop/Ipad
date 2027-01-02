#ifndef SBOSharedMemory_h
#define SBOSharedMemory_h

#include <stdint.h>
#include <string.h>

#define SBO_SHMEM_SIZE      0x10000u  // 64 KB (4 iOS pages)
#define SBO_TBL_OFFSET      0xF000u   // pre-resolved ObjC pointers (1 KB)
#define SBO_SCR_OFFSET      0xF400u   // JS NSInvocation scratch (3 KB)
#define SBO_MAX_COMMANDS    760u      // 760 * 80 + 32 = 60,832 bytes (< 0xF000)
#define SBO_TEXT_MAX_BYTES  48u

typedef enum : uint32_t {
    SBOCmdTypeNone     = 0,
    SBOCmdTypeBox      = 1,
    SBOCmdTypeLine     = 2,
    SBOCmdTypeText     = 3,
    SBOCmdTypeFillRect = 4,
} SBOCmdType;

typedef enum : uint32_t {
    SBOOrientationPortrait       = 0,
    SBOOrientationLandscapeLeft  = 1, // Notch / Dynamic Island on left (+90 deg)
    SBOOrientationLandscapeRight = 2, // Notch / Dynamic Island on right (-90 deg)
    SBOOrientationUpsideDown     = 3,
} SBOOrientation;

// 80-byte fixed draw command shared between IPA and SpringBoard's JSContext.
typedef struct __attribute__((packed)) {
    uint32_t type;      // +0x00 SBOCmdType
    uint32_t rgba;      // +0x04 0xRRGGBBAA
    float    x1;        // +0x08 box.x / line.x1 / text.x
    float    y1;        // +0x0c box.y / line.y1 / text.y
    float    x2;        // +0x10 box.w / line.x2 / text.fontSize
    float    y2;        // +0x14 box.h / line.y2 / unused
    float    lineWidth; // +0x18 stroke width
    uint32_t textLen;   // +0x1c UTF-8 byte length (<= 47)
    char     text[SBO_TEXT_MAX_BYTES]; // +0x20..+0x4f
} SBODrawCmd;

// Header at offset 0x00 of the 16 KB shared page.
typedef struct __attribute__((packed)) {
    uint32_t magic;     // +0x00 'SBO2' (0x324F4253)
    uint32_t seq;       // +0x04 incremented by IPA on every frame update
    uint32_t count;     // +0x08 active commands (0..SBO_MAX_COMMANDS)
    uint32_t active;    // +0x0c 1 = render, 0 = tear down / hide
    float    screenW;   // +0x10
    float    screenH;   // +0x14
    float    screenScale; // +0x18
    uint32_t orientation; // +0x1c SBOOrientation (0=Portrait, 1=LandLeft, 2=LandRight, 3=UpsideDown)
    SBODrawCmd cmds[SBO_MAX_COMMANDS]; // +0x20..
} SBOSharedPage;

#define SBO_SHMEM_MAGIC 0x324F4253u

static inline void SBOPushBox(SBODrawCmd *cmds, uint32_t *idx,
                              float x, float y, float w, float h,
                              uint32_t rgba, float lineWidth) {
    if (!cmds || !idx || *idx >= SBO_MAX_COMMANDS) return;
    cmds[(*idx)++] = (SBODrawCmd){
        .type = SBOCmdTypeBox, .rgba = rgba,
        .x1 = x, .y1 = y, .x2 = w, .y2 = h, .lineWidth = lineWidth
    };
}

static inline void SBOPushFillRect(SBODrawCmd *cmds, uint32_t *idx,
                                   float x, float y, float w, float h,
                                   uint32_t rgba) {
    if (!cmds || !idx || *idx >= SBO_MAX_COMMANDS) return;
    cmds[(*idx)++] = (SBODrawCmd){
        .type = SBOCmdTypeFillRect, .rgba = rgba,
        .x1 = x, .y1 = y, .x2 = w, .y2 = h
    };
}

static inline void SBOPushLine(SBODrawCmd *cmds, uint32_t *idx,
                               float x1, float y1, float x2, float y2,
                               uint32_t rgba, float lineWidth) {
    if (!cmds || !idx || *idx >= SBO_MAX_COMMANDS) return;
    cmds[(*idx)++] = (SBODrawCmd){
        .type = SBOCmdTypeLine, .rgba = rgba,
        .x1 = x1, .y1 = y1, .x2 = x2, .y2 = y2, .lineWidth = lineWidth
    };
}

static inline void SBOPushText(SBODrawCmd *cmds, uint32_t *idx,
                               float x, float y, float fontSize,
                               uint32_t rgba, const char *utf8) {
    if (!cmds || !idx || !utf8 || *idx >= SBO_MAX_COMMANDS) return;
    SBODrawCmd cmd = {0};
    cmd.type = SBOCmdTypeText;
    cmd.rgba = rgba;
    cmd.x1 = x;
    cmd.y1 = y;
    cmd.x2 = fontSize;
    size_t len = strlen(utf8);
    if (len >= SBO_TEXT_MAX_BYTES) len = SBO_TEXT_MAX_BYTES - 1;
    if (len > 0) memcpy(cmd.text, utf8, len);
    cmd.text[len] = '\0';
    cmd.textLen = (uint32_t)len;
    cmds[(*idx)++] = cmd;
}

#endif /* SBOSharedMemory_h */
