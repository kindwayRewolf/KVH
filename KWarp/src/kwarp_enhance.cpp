/*
 * kwarp_enhance.cpp - Password enhancement (auto-password + hybrid mixing)
 */

#include "../include/kwarp.h"
#include <string.h>
#include <stdio.h>

/* -- Auto-password generation --------------------------------
 *
 * Matches KvhWarp.py _generate_auto_password() exactly:
 * 1. File <= 1MB: SHA256(entire file) = content_hash
 * 2. File > 1MB: SHA256(first_512 + last_512 + middle_512)
 * 3. PBKDF2-SHA256(content_hash, file_size_LE_8bytes, 1000 iterations, 32 bytes)
 * 4. Base64-encode -> take first 24 chars, pad with 'A'
 */

std::string kwarp_generate_auto_password(const wchar_t *filePath) {
    HANDLE hFile = CreateFileW(filePath, GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return std::string(24, 'A');

    LARGE_INTEGER li;
    GetFileSizeEx(hFile, &li);
    u64 fileSize = (u64)li.QuadPart;

    u8 content_hash[32];

    if (fileSize <= 1024 * 1024) {
        /* Small file: hash entire content */
        u8 *buf = (u8 *)malloc((size_t)fileSize);
        if (!buf) { CloseHandle(hFile); return std::string(24, 'A'); }
        DWORD bytesRead = 0;
        ReadFile(hFile, buf, (DWORD)fileSize, &bytesRead, NULL);
        kwarp_sha256(buf, (size_t)fileSize, content_hash);
        free(buf);
    } else {
        /* Large file: sample first + last + middle 512B */
        u8 samples[1536];
        DWORD bytesRead = 0;

        /* First 512 */
        SetFilePointer(hFile, 0, NULL, FILE_BEGIN);
        ReadFile(hFile, samples, 512, &bytesRead, NULL);

        /* Last 512 */
        LARGE_INTEGER seekPos;
        seekPos.QuadPart = (LONGLONG)(fileSize - 512);
        SetFilePointerEx(hFile, seekPos, NULL, FILE_BEGIN);
        ReadFile(hFile, samples + 512, 512, &bytesRead, NULL);

        /* Middle 512 */
        seekPos.QuadPart = (LONGLONG)(fileSize / 2);
        SetFilePointerEx(hFile, seekPos, NULL, FILE_BEGIN);
        ReadFile(hFile, samples + 1024, 512, &bytesRead, NULL);

        kwarp_sha256(samples, 1536, content_hash);
    }
    CloseHandle(hFile);

    /* PBKDF2: salt = file_size as 8-byte LE */
    u8 salt[8];
    for (int i = 0; i < 8; i++) salt[i] = (u8)(fileSize >> (i * 8));

    u8 strengthened[32];
    kwarp_pbkdf2_sha256(content_hash, 32, salt, 8, 1000, strengthened, 32);

    /* Base64 encode -> take first 24 chars, pad with 'A' */
    char b64[64];
    kwarp_base64_encode(strengthened, 32, b64, sizeof(b64));

    std::string result(b64);
    if (result.size() > 24) result.resize(24);
    while (result.size() < 24) result += 'A';

    SecureZeroMemory(content_hash, 32);
    SecureZeroMemory(strengthened, 32);
    return result;
}

/* -- Hybrid-password generation ------------------------------
 *
 * Matches KvhWarp.py _generate_hybrid_password() exactly:
 * 1. user_bytes = userPassword[:64]
 * 2. auto_bytes = autoPassword[:32]
 * 3. mix_forward = HMAC-SHA256(key=user_bytes, data=auto_bytes)
 * 4. mix_reverse = HMAC-SHA256(key=auto_bytes, data=user_bytes)
 * 5. combined = forward(32) + reverse(32) = 64 bytes
 * 6. Base64-encode -> take first 43 chars
 */

std::string kwarp_generate_hybrid_password(const char *userPassword, const char *autoPassword) {
    size_t userLen = strlen(userPassword);
    size_t autoLen = strlen(autoPassword);
    if (userLen > 64) userLen = 64;
    if (autoLen > 32) autoLen = 32;

    u8 mix_forward[32], mix_reverse[32];
    kwarp_hmac_sha256((const u8 *)userPassword, userLen,
                      (const u8 *)autoPassword, autoLen, mix_forward);
    kwarp_hmac_sha256((const u8 *)autoPassword, autoLen,
                      (const u8 *)userPassword, userLen, mix_reverse);

    u8 combined[64];
    memcpy(combined, mix_forward, 32);
    memcpy(combined + 32, mix_reverse, 32);

    char b64[128];
    kwarp_base64_encode(combined, 64, b64, sizeof(b64));

    std::string result(b64);
    if (result.size() > 43) result.resize(43);

    SecureZeroMemory(mix_forward, 32);
    SecureZeroMemory(mix_reverse, 32);
    SecureZeroMemory(combined, 64);
    return result;
}
