/*
 * kwarp_util.cpp - Utility functions (encoding, endian, logging)
 */

#include "../include/kwarp.h"
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* -- Logging ------------------------------------------------- */

static KWarpLogFn g_logFn = NULL;

void kwarp_set_log(KWarpLogFn fn) {
    g_logFn = fn;
}

void LogMsg(const wchar_t *fmt, ...) {
    wchar_t buf[1024];
    va_list args;
    va_start(args, fmt);
    vswprintf(buf, 1024, fmt, args);
    va_end(args);
    if (g_logFn) g_logFn(buf);
}

/* -- String Encoding ----------------------------------------- */

std::string kwarp_wide_to_utf8(const wchar_t *wide) {
    int len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (len <= 1) return std::string();
    std::string s(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, &s[0], len, NULL, NULL);
    return s;
}

std::wstring kwarp_utf8_to_wide(const char *utf8) {
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (len <= 1) return std::wstring();
    std::wstring s(len - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, &s[0], len);
    return s;
}

/* -- Hex Conversion ------------------------------------------ */

std::string kwarp_bytes_to_hex(const u8 *data, size_t len) {
    std::string hex;
    hex.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        char buf[3];
        sprintf(buf, "%02x", data[i]);
        hex += buf;
    }
    return hex;
}

bool kwarp_hex_to_bytes(const char *hex, u8 *out, size_t maxLen, size_t *outLen) {
    size_t hexLen = strlen(hex);
    if (hexLen % 2 != 0) return false;
    size_t byteLen = hexLen / 2;
    if (byteLen > maxLen) return false;
    for (size_t i = 0; i < byteLen; i++) {
        unsigned int val;
        if (sscanf(hex + i * 2, "%02x", &val) != 1) return false;
        out[i] = (u8)val;
    }
    if (outLen) *outLen = byteLen;
    return true;
}

/* -- Endian -------------------------------------------------- */

u32 kwarp_read_u32_le(const u8 *p) {
    return p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24);
}

u32 kwarp_read_u32_be(const u8 *p) {
    return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

void kwarp_write_u32_le(u8 *p, u32 v) {
    p[0] = (u8)(v); p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

void kwarp_write_u32_be(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)(v);
}

/* -- ESLock IV ----------------------------------------------- */

void kwarp_eslock_iv(u8 iv[16]) {
    for (int i = 0; i < 16; i++) iv[i] = (u8)i;
}
