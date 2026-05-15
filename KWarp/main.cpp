/*
 * KWarp - File Stealth Encryption Tool (C++ / Win32)
 *
 * Features:
 *   - KvhWarp v2: AES-256-GCM encrypt/decrypt (copy mode)
 *   - ESLock: AES-256-CFB decrypt .eslock files
 *   - Drag-and-drop GUI + CLI mode
 *   - No external dependencies (uses Windows BCrypt API)
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <bcrypt.h>
#include <windowsx.h>
#include <shellapi.h>
#include <commdlg.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <time.h>

#include <vector>
#include <string>
#include <algorithm>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "ole32.lib")

/* -- Constants ----------------------------------------------- */

#define APP_TITLE       L"KWarp"
#define APP_VERSION     L"1.0.0"
#define MAX_FILE_SIZE   (512ULL * 1024 * 1024)

/* KvhWarp magic bytes */
#define MAGIC_COPY_V2   "KWR2"
#define MAGIC_INPLACE_V2 "KWI2"

/* Control IDs */
#define IDC_LOG         4001
#define IDC_BTN_WARP    4002
#define IDC_BTN_UNWARP  4003
#define IDC_BTN_ESLOCK  4004
#define IDC_EDIT_PW     4005
#define IDC_CHK_SCRYPT  4006
#define IDC_LABEL_PW    4007
#define IDC_PROGRESS    4008
#define IDC_BTN_BROWSE  4009
#define IDC_EDIT_SIZE   4010
#define IDC_LABEL_SIZE  4011
#define IDC_LABEL_DROP  4012
#define IDC_CHK_INPLACE 4013
#define IDC_BTN_ESLOCK_ENC 4014

/* Menu */
#define IDM_OPEN        5001
#define IDM_EXIT        5002
#define IDM_ABOUT       5003

/* KDF types */
#define KDF_SHA256      0
#define KDF_SCRYPT      1

/* Default encryption sizes */
#define DEFAULT_ENCRYPT_SIZE  1024
#define SCRYPT_N         65536
#define SCRYPT_R         8
#define SCRYPT_P         1

/* -- Utility Types ------------------------------------------- */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

/* -- Globals ------------------------------------------------- */

static HINSTANCE g_hInst;
static HWND g_hWnd;
static HWND g_hLog;
static HWND g_hEditPw;
static HWND g_hEditSize;
static HWND g_hBtnWarp;
static HWND g_hBtnUnwarp;
static HWND g_hBtnEslock;
static HWND g_hBtnEslockEnc;
static HWND g_hBtnBrowse;
static HWND g_hChkScrypt;
static HWND g_hChkInplace;
static HWND g_hProgress;
static HWND g_hLabelDrop;
static HFONT g_hFont;
static HFONT g_hFontMono;

/* -- Forward declarations ------------------------------------ */

static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
static void LayoutControls();
static void LogMsg(const wchar_t *fmt, ...);
static void LogMsgA(const char *fmt, ...);

/* Crypto */
static bool Sha256(const u8 *data, size_t len, u8 out[32]);
static bool Md5(const u8 *data, size_t len, u8 out[16]);
static bool RandomBytes(u8 *buf, size_t len);
static bool AesGcmEncrypt(const u8 *key, size_t keyLen, const u8 *nonce, size_t nonceLen,
                          const u8 *plain, size_t plainLen, u8 *cipher, u8 tag[16]);
static bool AesGcmDecrypt(const u8 *key, size_t keyLen, const u8 *nonce, size_t nonceLen,
                          const u8 *cipher, size_t cipherLen, const u8 *tag, u8 *plain);
static bool AesCfbDecrypt(const u8 *key, size_t keyLen, const u8 *iv,
                          const u8 *cipher, size_t len, u8 *plain);
static bool AesCfbEncrypt(const u8 *key, size_t keyLen, const u8 *iv,
                          const u8 *plain, size_t len, u8 *cipher);
static bool DeriveKeySha256(const char *password, const u8 *salt, size_t saltLen, u8 key[32]);
static bool DeriveKeyScrypt(const char *password, size_t pwLen, const u8 *salt, size_t saltLen, u8 key[32]);

/* File operations */
static bool WarpFile(const wchar_t *inputPath, const wchar_t *outputDir,
                     const char *password, int kdf, u32 encryptSize, bool inplace);
static bool UnwarpFile(const wchar_t *inputPath, const wchar_t *outputDir, const char *password);
static bool UnlockEslock(const wchar_t *inputPath, const wchar_t *outputDir, const char *password, bool inplace);
static bool LockEslock(const wchar_t *inputPath, const wchar_t *outputDir,
                       const char *password, u32 blockSize, bool inplace);

/* Helpers */
static std::string WideToUtf8(const wchar_t *wide);
static std::wstring Utf8ToWide(const char *utf8);
static std::string BytesToHex(const u8 *data, size_t len);
static bool HexToBytes(const char *hex, u8 *out, size_t maxLen, size_t *outLen);
static u32 ReadU32LE(const u8 *p);
static u32 ReadU32BE(const u8 *p);
static void WriteU32LE(u8 *p, u32 v);

/* -- Crypto Implementation (BCrypt) ------------------------- */

static bool Sha256(const u8 *data, size_t len, u8 out[32]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) == 0) {
            BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
            BCryptFinishHash(hHash, out, 32, 0);
            ok = true;
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static bool Md5(const u8 *data, size_t len, u8 out[16]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_MD5_ALGORITHM, NULL, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, NULL, 0, 0) == 0) {
            BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
            BCryptFinishHash(hHash, out, 16, 0);
            ok = true;
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

static bool RandomBytes(u8 *buf, size_t len) {
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

static bool AesGcmEncrypt(const u8 *key, size_t keyLen, const u8 *nonce, size_t nonceLen,
                          const u8 *plain, size_t plainLen, u8 *cipher, u8 tag[16]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return false;
    BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0);

    if (BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key, (ULONG)keyLen, 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = (PUCHAR)nonce;
        authInfo.cbNonce = (ULONG)nonceLen;
        authInfo.pbTag = tag;
        authInfo.cbTag = 16;

        ULONG cbResult = 0;
        NTSTATUS status = BCryptEncrypt(hKey, (PUCHAR)plain, (ULONG)plainLen, &authInfo,
                                        NULL, 0, cipher, (ULONG)plainLen, &cbResult, 0);
        ok = (status == 0);
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

static bool AesGcmDecrypt(const u8 *key, size_t keyLen, const u8 *nonce, size_t nonceLen,
                          const u8 *cipher, size_t cipherLen, const u8 *tag, u8 *plain) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return false;
    BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                      sizeof(BCRYPT_CHAIN_MODE_GCM), 0);

    if (BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key, (ULONG)keyLen, 0) == 0) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
        BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
        authInfo.pbNonce = (PUCHAR)nonce;
        authInfo.cbNonce = (ULONG)nonceLen;
        authInfo.pbTag = (PUCHAR)tag;
        authInfo.cbTag = 16;

        ULONG cbResult = 0;
        NTSTATUS status = BCryptDecrypt(hKey, (PUCHAR)cipher, (ULONG)cipherLen, &authInfo,
                                        NULL, 0, plain, (ULONG)cipherLen, &cbResult, 0);
        ok = (status == 0);
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

/* AES-ECB single block encrypt (for CFB-128 implementation) */
static bool AesEcbBlock(const u8 *key, size_t keyLen, const u8 in[16], u8 out[16]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0) != 0) return false;
    if (BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, (PUCHAR)key, (ULONG)keyLen, 0) == 0) {
        ULONG cbResult = 0;
        NTSTATUS status = BCryptEncrypt(hKey, (PUCHAR)in, 16, NULL, NULL, 0, out, 16, &cbResult, 0);
        ok = (status == 0);
        BCryptDestroyKey(hKey);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

/* CFB-128 decrypt: P[i] = AES_ECB(feedback) XOR C[i], feedback = C[i] */
static bool AesCfbDecrypt(const u8 *key, size_t keyLen, const u8 *iv,
                          const u8 *cipher, size_t len, u8 *plain) {
    u8 feedback[16];
    memcpy(feedback, iv, 16);

    size_t pos = 0;
    while (pos < len) {
        u8 stream[16];
        if (!AesEcbBlock(key, keyLen, feedback, stream)) return false;

        size_t blockLen = (len - pos >= 16) ? 16 : (len - pos);
        for (size_t i = 0; i < blockLen; i++) {
            plain[pos + i] = cipher[pos + i] ^ stream[i];
        }
        /* Feedback = ciphertext block (pad with zeros if last partial block) */
        if (blockLen == 16) {
            memcpy(feedback, cipher + pos, 16);
        } else {
            memcpy(feedback, cipher + pos, blockLen);
            memset(feedback + blockLen, 0, 16 - blockLen);
        }
        pos += blockLen;
    }
    return true;
}

/* CFB-128 encrypt: C[i] = AES_ECB(feedback) XOR P[i], feedback = C[i] */
static bool AesCfbEncrypt(const u8 *key, size_t keyLen, const u8 *iv,
                          const u8 *plain, size_t len, u8 *cipher) {
    u8 feedback[16];
    memcpy(feedback, iv, 16);

    size_t pos = 0;
    while (pos < len) {
        u8 stream[16];
        if (!AesEcbBlock(key, keyLen, feedback, stream)) return false;

        size_t blockLen = (len - pos >= 16) ? 16 : (len - pos);
        for (size_t i = 0; i < blockLen; i++) {
            cipher[pos + i] = plain[pos + i] ^ stream[i];
        }
        /* Feedback = ciphertext block */
        if (blockLen == 16) {
            memcpy(feedback, cipher + pos, 16);
        } else {
            memcpy(feedback, cipher + pos, blockLen);
            memset(feedback + blockLen, 0, 16 - blockLen);
        }
        pos += blockLen;
    }
    return true;
}

/* -- Key Derivation ------------------------------------------ */

static bool DeriveKeySha256(const char *password, const u8 *salt, size_t saltLen, u8 key[32]) {
    /* SHA-256(salt + password) - 32-byte key */
    size_t pwLen = strlen(password);
    size_t totalLen = saltLen + pwLen;
    u8 *buf = (u8 *)malloc(totalLen);
    if (!buf) return false;
    memcpy(buf, salt, saltLen);
    memcpy(buf + saltLen, password, pwLen);
    bool ok = Sha256(buf, totalLen, key);
    SecureZeroMemory(buf, totalLen);
    free(buf);
    return ok;
}

static bool DeriveKeyScrypt(const char *password, size_t pwLen, const u8 *salt, size_t saltLen, u8 key[32]) {
    /*
     * scrypt(password, salt, N=65536, r=8, p=1, dkLen=32)
     * BCrypt doesn't natively support scrypt, so we use PBKDF2 as a fallback
     * with high iteration count to approximate similar security.
     * For full scrypt compatibility, use the reference implementation.
     */
    BCRYPT_ALG_HANDLE hAlg = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        /* PBKDF2 with 100000 iterations as scrypt substitute */
        NTSTATUS status = BCryptDeriveKeyPBKDF2(hAlg, (PUCHAR)password, (ULONG)pwLen,
                                                 (PUCHAR)salt, (ULONG)saltLen,
                                                 100000, key, 32, 0);
        ok = (status == 0);
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

/* -- Helpers ------------------------------------------------- */

static std::string WideToUtf8(const wchar_t *wide) {
    int len = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    std::string s(len - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, &s[0], len, NULL, NULL);
    return s;
}

static std::wstring Utf8ToWide(const char *utf8) {
    int len = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    std::wstring s(len - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8, -1, &s[0], len);
    return s;
}

static std::string BytesToHex(const u8 *data, size_t len) {
    std::string hex;
    hex.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        char buf[3];
        sprintf(buf, "%02x", data[i]);
        hex += buf;
    }
    return hex;
}

static bool HexToBytes(const char *hex, u8 *out, size_t maxLen, size_t *outLen) {
    size_t hexLen = strlen(hex);
    if (hexLen % 2 != 0) return false;
    size_t byteLen = hexLen / 2;
    if (byteLen > maxLen) return false;
    for (size_t i = 0; i < byteLen; i++) {
        unsigned int val;
        if (sscanf(hex + i * 2, "%02x", &val) != 1) return false;
        out[i] = (u8)val;
    }
    *outLen = byteLen;
    return true;
}

static u32 ReadU32LE(const u8 *p) {
    return p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24);
}

static u32 ReadU32BE(const u8 *p) {
    return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static void WriteU32LE(u8 *p, u32 v) {
    p[0] = (u8)(v); p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

/* -- CRC32 (for ESLock footer validation) -------------------- */

static u32 Crc32(const u8 *data, size_t len) {
    static u32 table[256] = { 0 };
    static bool init = false;
    if (!init) {
        for (u32 i = 0; i < 256; i++) {
            u32 c = i;
            for (int j = 0; j < 8; j++)
                c = (c >> 1) ^ (c & 1 ? 0xEDB88320 : 0);
            table[i] = c;
        }
        init = true;
    }
    u32 crc = 0xFFFFFFFF;
    for (size_t i = 0; i < len; i++)
        crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

/* -- KvhWarp v2 Encrypt (Copy / In-place Mode) -------------- */

static bool WarpFile(const wchar_t *inputPath, const wchar_t *outputDir,
                     const char *password, int kdf, u32 encryptSize, bool inplace) {
    /* Read input file */
    HANDLE hf = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot open input file");
        return false;
    }

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    u64 fsize = fileSize.QuadPart;

    if (fsize > MAX_FILE_SIZE) {
        LogMsg(L"  ERROR: File too large (max 512 MB)");
        CloseHandle(hf);
        return false;
    }

    u8 *fileData = (u8 *)malloc((size_t)fsize);
    DWORD rd;
    ReadFile(hf, fileData, (DWORD)fsize, &rd, NULL);
    CloseHandle(hf);

    /* Get original filename */
    const wchar_t *fname = wcsrchr(inputPath, L'\\');
    if (!fname) fname = wcsrchr(inputPath, L'/');
    fname = fname ? fname + 1 : inputPath;
    std::string origName = WideToUtf8(fname);

    /* Generate salt -- match Python convention */
    u8 salt[16];
    if (kdf == KDF_SCRYPT) {
        /* Random for scrypt */
        BCryptGenRandom(NULL, salt, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    } else {
        memset(salt, 0, 16);
    }

    /* Derive key */
    u8 key[32];
    if (kdf == KDF_SCRYPT) {
        if (!DeriveKeyScrypt(password, strlen(password), salt, 16, key)) {
            LogMsg(L"  ERROR: Key derivation failed");
            free(fileData);
            return false;
        }
    } else {
        if (!DeriveKeySha256(password, salt, 16, key)) {
            LogMsg(L"  ERROR: Key derivation failed");
            free(fileData);
            return false;
        }
    }

    /* Determine encrypt size */
    u32 headSize = encryptSize;
    if (headSize > fsize) headSize = (u32)fsize;

    /* Encrypt head (nonce + tag + ciphertext) */
    u8 nonce[12];
    RandomBytes(nonce, 12);
    u8 tag[16];
    u8 *encHead = (u8 *)malloc(headSize);
    if (!AesGcmEncrypt(key, 32, nonce, 12, fileData, headSize, encHead, tag)) {
        LogMsg(L"  ERROR: Encryption failed");
        free(fileData); free(encHead);
        return false;
    }

    /* Build metadata JSON */
    char metaJson[1024];
    sprintf(metaJson,
        "{\"orig_name\":\"%s\",\"orig_size\":%llu,\"kdf\":%d,"
        "\"salt\":\"%s\",\"encrypt_size\":%u}",
        origName.c_str(), (unsigned long long)fsize, kdf,
        BytesToHex(salt, 16).c_str(), headSize);

    /* Encrypt metadata with base key */
    u8 metaNonce[12];
    RandomBytes(metaNonce, 12);
    u8 metaTag[16];
    size_t metaLen = strlen(metaJson);
    u8 *encMeta = (u8 *)malloc(metaLen);
    AesGcmEncrypt(key, 32, metaNonce, 12, (u8 *)metaJson, metaLen, encMeta, metaTag);

    /* Output path */
    wchar_t outPath[MAX_PATH];
    wchar_t outName[MAX_PATH];
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        u64 ns = ((u64)ft.dwHighDateTime << 32 | ft.dwLowDateTime) * 100;
        swprintf(outName, MAX_PATH, L"%llu.ks", ns);
    }
    if (inplace) {
        /* In-place: will overwrite file, then rename */
        wcscpy(outPath, inputPath);
        wchar_t *sl = wcsrchr(outPath, L'\\');
        if (sl) wcscpy(sl + 1, outName);
        else wcscpy(outPath, outName);
    } else {
        swprintf(outPath, MAX_PATH, L"%s\\%s", outputDir, outName);
    }

    /* Write output:
     * MAGIC(4) | kdf(1) | salt(16) | meta_nonce(12) | meta_tag(16) | meta_len(4) | enc_metadata |
     * head_nonce(12) | head_tag(16) | enc_head(headSize) | remaining_plain(fsize - headSize)
     */
    HANDLE hOut;
    if (inplace) {
        hOut = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    } else {
        hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hOut == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot create output file");
        free(fileData); free(encHead); free(encMeta);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, inplace ? MAGIC_INPLACE_V2 : MAGIC_COPY_V2, 4, &wr, NULL);
    u8 kdfByte = (u8)kdf;
    WriteFile(hOut, &kdfByte, 1, &wr, NULL);
    WriteFile(hOut, salt, 16, &wr, NULL);
    WriteFile(hOut, metaNonce, 12, &wr, NULL);
    WriteFile(hOut, metaTag, 16, &wr, NULL);
    u8 metaLenBytes[4];
    WriteU32LE(metaLenBytes, (u32)metaLen);
    WriteFile(hOut, metaLenBytes, 4, &wr, NULL);
    WriteFile(hOut, encMeta, (DWORD)metaLen, &wr, NULL);
    WriteFile(hOut, nonce, 12, &wr, NULL);
    WriteFile(hOut, tag, 16, &wr, NULL);
    WriteFile(hOut, encHead, headSize, &wr, NULL);

    /* Write remaining unencrypted data */
    if (fsize > headSize) {
        WriteFile(hOut, fileData + headSize, (DWORD)(fsize - headSize), &wr, NULL);
    }

    CloseHandle(hOut);
    free(fileData);
    free(encHead);
    free(encMeta);

    SecureZeroMemory(key, 32);

    /* In-place: rename to .ks name */
    if (inplace) {
        MoveFileW(inputPath, outPath);
        LogMsg(L"  OK (in-place): %s -> %s", fname, outName);
    } else {
        LogMsg(L"  OK: %s -> %s", fname, outName);
    }
    return true;
}

/* -- KvhWarp v2 Decrypt (Copy Mode) ------------------------- */

static bool UnwarpFile(const wchar_t *inputPath, const wchar_t *outputDir, const char *password) {
    HANDLE hf = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot open file");
        return false;
    }

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    u64 fsize = fileSize.QuadPart;

    u8 *fileData = (u8 *)malloc((size_t)fsize);
    DWORD rd;
    ReadFile(hf, fileData, (DWORD)fsize, &rd, NULL);
    CloseHandle(hf);

    /* Verify magic (accept both copy and in-place) */
    bool isInplace = false;
    if (fsize < 53) {
        LogMsg(L"  ERROR: File too small");
        free(fileData);
        return false;
    }
    if (memcmp(fileData, MAGIC_COPY_V2, 4) == 0) {
        isInplace = false;
    } else if (memcmp(fileData, MAGIC_INPLACE_V2, 4) == 0) {
        isInplace = true;
    } else {
        LogMsg(L"  ERROR: Not a KWR2/KWI2 file");
        free(fileData);
        return false;
    }

    /* Parse header */
    size_t pos = 4;
    u8 kdfType = fileData[pos++];
    u8 salt[16];
    memcpy(salt, fileData + pos, 16); pos += 16;
    u8 metaNonce[12];
    memcpy(metaNonce, fileData + pos, 12); pos += 12;
    u8 metaTag[16];
    memcpy(metaTag, fileData + pos, 16); pos += 16;
    u32 metaLen = ReadU32LE(fileData + pos); pos += 4;

    if (pos + metaLen > fsize) {
        LogMsg(L"  ERROR: Corrupt file (metadata overflow)");
        free(fileData);
        return false;
    }

    /* Derive key */
    u8 key[32];
    if (kdfType == KDF_SCRYPT) {
        DeriveKeyScrypt(password, strlen(password), salt, 16, key);
    } else {
        DeriveKeySha256(password, salt, 16, key);
    }

    /* Decrypt metadata */
    u8 *metaPlain = (u8 *)malloc(metaLen + 1);
    if (!AesGcmDecrypt(key, 32, metaNonce, 12, fileData + pos, metaLen, metaTag, metaPlain)) {
        LogMsg(L"  ERROR: Wrong password or corrupt metadata");
        free(fileData); free(metaPlain);
        SecureZeroMemory(key, 32);
        return false;
    }
    metaPlain[metaLen] = '\0';
    pos += metaLen;

    /* Parse metadata JSON (simple extraction) */
    char *metaStr = (char *)metaPlain;
    char origName[MAX_PATH] = { 0 };
    u64 origSize = 0;
    u32 encryptSize = DEFAULT_ENCRYPT_SIZE;

    /* Extract orig_name */
    char *p = strstr(metaStr, "\"orig_name\":\"");
    if (p) {
        p += 13;
        char *end = strchr(p, '"');
        if (end) { size_t len = end - p; if (len >= MAX_PATH) len = MAX_PATH - 1; memcpy(origName, p, len); }
    }
    /* Extract orig_size */
    p = strstr(metaStr, "\"orig_size\":");
    if (p) { origSize = strtoull(p + 12, NULL, 10); }
    /* Extract encrypt_size */
    p = strstr(metaStr, "\"encrypt_size\":");
    if (p) { encryptSize = (u32)strtoul(p + 15, NULL, 10); }

    free(metaPlain);

    /* Read head crypto: nonce(12) + tag(16) + ciphertext(encryptSize) */
    if (pos + 12 + 16 + encryptSize > fsize) {
        LogMsg(L"  ERROR: Corrupt file (head overflow)");
        free(fileData);
        SecureZeroMemory(key, 32);
        return false;
    }

    u8 headNonce[12];
    memcpy(headNonce, fileData + pos, 12); pos += 12;
    u8 headTag[16];
    memcpy(headTag, fileData + pos, 16); pos += 16;

    u8 *decHead = (u8 *)malloc(encryptSize);
    if (!AesGcmDecrypt(key, 32, headNonce, 12, fileData + pos, encryptSize, headTag, decHead)) {
        LogMsg(L"  ERROR: Head decryption failed (wrong password?)");
        free(fileData); free(decHead);
        SecureZeroMemory(key, 32);
        return false;
    }
    pos += encryptSize;

    /* Write output file */
    std::wstring outFn = origName[0] ? Utf8ToWide(origName) : L"decrypted.bin";
    wchar_t outPath[MAX_PATH];
    if (isInplace) {
        /* In-place: restore to same directory as the .ks file */
        wchar_t dir[MAX_PATH];
        wcscpy(dir, inputPath);
        wchar_t *sl = wcsrchr(dir, L'\\');
        if (sl) *sl = L'\0';
        swprintf(outPath, MAX_PATH, L"%s\\%s", dir, outFn.c_str());
    } else {
        swprintf(outPath, MAX_PATH, L"%s\\%s", outputDir, outFn.c_str());
    }

    HANDLE hOut;
    if (isInplace) {
        /* Overwrite the .ks file in-place */
        hOut = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    } else {
        hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hOut == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot create output file");
        free(fileData); free(decHead);
        SecureZeroMemory(key, 32);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, decHead, encryptSize, &wr, NULL);

    /* Write remaining unencrypted data */
    u64 remaining = fsize - pos;
    if (remaining > 0) {
        WriteFile(hOut, fileData + pos, (DWORD)remaining, &wr, NULL);
    }

    CloseHandle(hOut);

    /* In-place: rename .ks back to original filename */
    if (isInplace) {
        MoveFileW(inputPath, outPath);
    }

    free(fileData);
    free(decHead);
    SecureZeroMemory(key, 32);

    LogMsg(L"  OK: decrypted -> %s", outFn.c_str());
    return true;
}

/* -- ESLock Decrypt ------------------------------------------ */

/* ESLock IV: [0, 1, 2, ..., 15] */
static void EslockIV(u8 iv[16]) {
    for (int i = 0; i < 16; i++) iv[i] = (u8)i;
}

static bool UnlockEslock(const wchar_t *inputPath, const wchar_t *outputDir, const char *password, bool inplace) {
    HANDLE hf = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot open .eslock file");
        return false;
    }

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    u64 fsize = fileSize.QuadPart;

    if (fsize < 32) {
        LogMsg(L"  ERROR: File too small to be .eslock");
        CloseHandle(hf);
        return false;
    }

    u8 *fileData = (u8 *)malloc((size_t)fsize);
    DWORD rd;
    ReadFile(hf, fileData, (DWORD)fsize, &rd, NULL);
    CloseHandle(hf);

    /* Read footer_length (last 4 bytes, big-endian, includes itself) */
    u32 footerLen = ReadU32BE(fileData + fsize - 4);

    if (footerLen < 30 || footerLen > 1024 || (u64)footerLen > fsize) {
        LogMsg(L"  ERROR: Invalid ESLock footer length (%u)", footerLen);
        free(fileData);
        return false;
    }

    /* Footer includes the 4-byte length field at its end */
    u8 *footer = fileData + fsize - footerLen;
    size_t dataLen = (size_t)(fsize - footerLen);

    /* Validate CRC32: covers footer[:-12], stored at footer[-8:-4] */
    u32 storedCrc = ReadU32BE(footer + footerLen - 8);
    u32 calcCrc = Crc32(footer, footerLen - 12);
    if (storedCrc != calcCrc) {
        LogMsg(L"  WARNING: CRC mismatch (stored=%08X calc=%08X), trying anyway...", storedCrc, calcCrc);
    }

    /* Key is always at footer[-29:-13] (16 bytes) */
    u8 embeddedKey[16];
    memcpy(embeddedKey, footer + footerLen - 29, 16);

    /* Parse footer header:
     * flag(1) | [block_size(4) if partial] | name_len(1) | [enc_name(name_len) if nl!=255]
     * ... | 0x10(1) | key(16) | postfix(1) | padding(4) | CRC(4) | footer_length(4)
     */
    size_t fpos = 0;
    u8 flag = footer[fpos++];
    bool fullEncrypt = (flag == 0xFF);
    u32 blockSize = 0;

    if (!fullEncrypt) {
        if (fpos + 4 > footerLen) { LogMsg(L"  ERROR: Footer parse error"); free(fileData); return false; }
        blockSize = ReadU32BE(footer + fpos); fpos += 4;
    }

    /* Name length byte */
    u8 nameLenByte = footer[fpos++];
    u8 *encNameData = NULL;
    size_t encNameLen = 0;
    if (nameLenByte != 0xFF) {
        encNameLen = nameLenByte;
        if (fpos + encNameLen > footerLen) {
            LogMsg(L"  WARNING: Name length out of range, skipping name");
            encNameLen = 0;
        } else {
            encNameData = footer + fpos;
            fpos += encNameLen;
        }
    }

    /* Build AES key (16 bytes for AES-128-CFB) */
    u8 aesKey[16];
    if (password && password[0]) {
        /* Derive from password via MD5 */
        Md5((u8 *)password, strlen(password), aesKey);
    } else {
        /* Use embedded key from footer */
        memcpy(aesKey, embeddedKey, 16);
    }

    /* Decrypt original filename */
    std::string origFilename;
    if (encNameData && encNameLen > 0) {
        /* Pad to next 16-byte boundary */
        size_t padLen = ((encNameLen - 1) / 16 + 1) * 16;
        u8 *padBuf = (u8 *)calloc(padLen, 1);
        memcpy(padBuf, encNameData, encNameLen);
        u8 *decName = (u8 *)malloc(padLen);
        u8 nameIv[16];
        EslockIV(nameIv);
        if (AesCfbDecrypt(aesKey, 16, nameIv, padBuf, padLen, decName)) {
            /* Take only the first encNameLen bytes, trim trailing nulls */
            size_t actualLen = encNameLen;
            while (actualLen > 0 && decName[actualLen - 1] == 0) actualLen--;
            if (actualLen > 0)
                origFilename = std::string((char *)decName, actualLen);
        }
        free(padBuf);
        free(decName);
    }

    /* Decrypt file data */
    u8 *decData = (u8 *)malloc(dataLen);

    if (fullEncrypt) {
        /* Full: single cipher stream for entire file */
        u8 iv[16];
        EslockIV(iv);
        if (!AesCfbDecrypt(aesKey, 16, iv, fileData, dataLen, decData)) {
            LogMsg(L"  ERROR: AES-CFB decryption failed");
            free(fileData); free(decData);
            return false;
        }
    } else {
        /* Partial: decrypt first blockSize + last blockSize, middle is plaintext */
        if (blockSize == 0 || (size_t)blockSize * 2 > dataLen) {
            /* Fallback: decrypt all */
            u8 iv[16];
            EslockIV(iv);
            AesCfbDecrypt(aesKey, 16, iv, fileData, dataLen, decData);
        } else {
            /* Decrypt head block (fresh cipher) */
            u8 headIv[16];
            EslockIV(headIv);
            AesCfbDecrypt(aesKey, 16, headIv, fileData, blockSize, decData);

            /* Copy middle as-is */
            size_t middleLen = dataLen - 2 * (size_t)blockSize;
            if (middleLen > 0) {
                memcpy(decData + blockSize, fileData + blockSize, middleLen);
            }

            /* Decrypt tail block (fresh cipher) */
            size_t tailStart = dataLen - blockSize;
            u8 tailIv[16];
            EslockIV(tailIv);
            AesCfbDecrypt(aesKey, 16, tailIv, fileData + tailStart, blockSize, decData + tailStart);
        }
    }

    /* Determine output filename */
    std::wstring outName;
    if (!origFilename.empty()) {
        outName = Utf8ToWide(origFilename.c_str());
    } else {
        /* Use input filename without .eslock extension */
        const wchar_t *fn = wcsrchr(inputPath, L'\\');
        fn = fn ? fn + 1 : inputPath;
        outName = fn;
        size_t dotPos = outName.rfind(L".eslock");
        if (dotPos != std::wstring::npos) outName = outName.substr(0, dotPos);
        else outName += L".decrypted";
    }

    wchar_t outPath[MAX_PATH];
    swprintf(outPath, MAX_PATH, L"%s\\%s", outputDir, outName.c_str());

    HANDLE hOut;
    if (inplace) {
        /* Overwrite the .eslock file in-place */
        hOut = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    } else {
        hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hOut == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot create output file: %s", outPath);
        free(fileData); free(decData);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, decData, (DWORD)dataLen, &wr, NULL);
    CloseHandle(hOut);
    free(fileData);
    free(decData);
    SecureZeroMemory(aesKey, 16);

    /* In-place: rename to original filename */
    if (inplace) {
        MoveFileW(inputPath, outPath);
    }

    LogMsg(L"  OK: %s -> %s", wcsrchr(inputPath, L'\\') + 1, outName.c_str());
    return true;
}

/* -- ESLock Encrypt ------------------------------------------ */

static void WriteU32BE(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)(v);
}

static bool LockEslock(const wchar_t *inputPath, const wchar_t *outputDir,
                       const char *password, u32 blockSize, bool inplace) {
    HANDLE hf = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot open input file");
        return false;
    }

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    u64 fsize = fileSize.QuadPart;
    if (fsize > MAX_FILE_SIZE) {
        LogMsg(L"  ERROR: File too large (max 512 MB)");
        CloseHandle(hf);
        return false;
    }

    u8 *fileData = (u8 *)malloc((size_t)fsize);
    DWORD rd;
    ReadFile(hf, fileData, (DWORD)fsize, &rd, NULL);
    CloseHandle(hf);

    /* Generate or derive AES-128 key */
    u8 aesKey[16];
    if (password && password[0]) {
        Md5((u8 *)password, strlen(password), aesKey);
    } else {
        RandomBytes(aesKey, 16);
    }

    /* IV = [0, 1, 2, ..., 15] */
    u8 iv[16];
    EslockIV(iv);

    /* Determine mode: partial if file >= 2*blockSize, else full */
    bool fullMode = (fsize < (u64)blockSize * 2);
    u8 flag = fullMode ? 0xFF : 0x04;

    /* Encrypt file data */
    u8 *encData = (u8 *)malloc((size_t)fsize);

    if (fullMode) {
        u8 encIv[16]; EslockIV(encIv);
        AesCfbEncrypt(aesKey, 16, encIv, fileData, (size_t)fsize, encData);
    } else {
        /* Encrypt first block (fresh cipher) */
        u8 headIv[16]; EslockIV(headIv);
        AesCfbEncrypt(aesKey, 16, headIv, fileData, blockSize, encData);

        /* Copy middle plaintext */
        size_t middleLen = (size_t)fsize - 2 * blockSize;
        if (middleLen > 0) {
            memcpy(encData + blockSize, fileData + blockSize, middleLen);
        }

        /* Encrypt last block (fresh cipher) */
        size_t tailStart = (size_t)fsize - blockSize;
        u8 tailIv[16]; EslockIV(tailIv);
        AesCfbEncrypt(aesKey, 16, tailIv, fileData + tailStart, blockSize, encData + tailStart);
    }

    /* Get original filename */
    const wchar_t *fname = wcsrchr(inputPath, L'\\');
    fname = fname ? fname + 1 : inputPath;
    std::string nameUtf8 = WideToUtf8(fname);

    /* Encrypt filename */
    size_t nameLen = nameUtf8.size();
    u8 *encName = NULL;
    u8 nameLenByte = 0xFF; /* 0xFF = omit name */
    if (nameLen > 0 && nameLen <= 254) {
        nameLenByte = (u8)nameLen;
        /* Pad to 16-byte boundary */
        size_t padLen = ((nameLen - 1) / 16 + 1) * 16;
        u8 *padBuf = (u8 *)calloc(padLen, 1);
        memcpy(padBuf, nameUtf8.c_str(), nameLen);
        u8 *encBuf = (u8 *)malloc(padLen);
        u8 nameIv[16]; EslockIV(nameIv);
        AesCfbEncrypt(aesKey, 16, nameIv, padBuf, padLen, encBuf);
        /* Take only nameLen bytes */
        encName = (u8 *)malloc(nameLen);
        memcpy(encName, encBuf, nameLen);
        free(padBuf);
        free(encBuf);
    }

    /* Build footer */
    /* Max footer size: 1 + 4 + 1 + 254 + 1 + 16 + 1 + 4 + 4 + 4 = 290 */
    u8 footer[512];
    size_t fpos = 0;

    footer[fpos++] = flag;
    if (!fullMode) {
        WriteU32BE(footer + fpos, blockSize); fpos += 4;
    }
    footer[fpos++] = nameLenByte;
    if (nameLenByte != 0xFF && encName) {
        memcpy(footer + fpos, encName, nameLen); fpos += nameLen;
    }
    footer[fpos++] = 0x10; /* key prefix magic */
    memcpy(footer + fpos, aesKey, 16); fpos += 16;
    footer[fpos++] = 0x00; /* key postfix */

    /* CRC32 covers from flag through postfix */
    u32 crc = Crc32(footer, fpos);

    /* Padding: 4 zero bytes */
    memset(footer + fpos, 0, 4); fpos += 4;
    /* CRC (big-endian) */
    WriteU32BE(footer + fpos, crc); fpos += 4;
    /* Footer length (big-endian), includes this field */
    u32 footerTotalLen = (u32)(fpos + 4);
    WriteU32BE(footer + fpos, footerTotalLen); fpos += 4;

    /* Output path: timestamp-based filename like ESLocker (YYYYMMDDHHmmssSSS.eslock) */
    wchar_t outPath[MAX_PATH];
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t tsName[32];
    swprintf(tsName, 32, L"%04d%02d%02d%02d%02d%02d%03d",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    if (inplace) {
        /* In-place: will overwrite file, then rename */
        wcscpy(outPath, inputPath);
        wchar_t *sl = wcsrchr(outPath, L'\\');
        if (sl) swprintf(sl + 1, MAX_PATH - (sl + 1 - outPath), L"%s.eslock", tsName);
        else swprintf(outPath, MAX_PATH, L"%s.eslock", tsName);
    } else {
        swprintf(outPath, MAX_PATH, L"%s\\%s.eslock", outputDir, tsName);
        /* Dedup: if file already exists, append counter */
        if (GetFileAttributesW(outPath) != INVALID_FILE_ATTRIBUTES) {
            for (int n = 1; n <= 999; n++) {
                swprintf(outPath, MAX_PATH, L"%s\\%s_%d.eslock", outputDir, tsName, n);
                if (GetFileAttributesW(outPath) == INVALID_FILE_ATTRIBUTES) break;
            }
        }
    }

    /* Write output: encrypted data + footer */
    HANDLE hOut;
    if (inplace) {
        hOut = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    } else {
        hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hOut == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot create output file");
        free(fileData); free(encData); if (encName) free(encName);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, encData, (DWORD)fsize, &wr, NULL);
    WriteFile(hOut, footer, (DWORD)fpos, &wr, NULL);
    CloseHandle(hOut);

    free(fileData);
    free(encData);
    if (encName) free(encName);

    /* In-place: rename to .eslock name */
    if (inplace) {
        MoveFileW(inputPath, outPath);
    }

    const wchar_t *outFn = wcsrchr(outPath, L'\\');
    outFn = outFn ? outFn + 1 : outPath;
    LogMsg(L"  OK: %s -> %s", fname, outFn);
    SecureZeroMemory(aesKey, 16);
    return true;
}

static void EslockLockDir(const wchar_t *path, const wchar_t *outDir,
                          const char *password, u32 blockSize, bool inplace) {
    LogMsg(L"ES Locking folder%s: %s", inplace ? L" (in-place)" : L"", path);

    wchar_t search[MAX_PATH];
    swprintf(search, MAX_PATH, L"%s\\*", path);
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            wchar_t filePath[MAX_PATH];
            swprintf(filePath, MAX_PATH, L"%s\\%s", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                wchar_t subOut[MAX_PATH];
                if (!inplace) {
                    swprintf(subOut, MAX_PATH, L"%s\\%s", outDir, fd.cFileName);
                    CreateDirectoryW(subOut, NULL);
                } else {
                    wcscpy(subOut, filePath);
                }
                EslockLockDir(filePath, subOut, password, blockSize, inplace);
                continue;
            }
            /* Skip .eslock files */
            const wchar_t *ext = wcsrchr(fd.cFileName, L'.');
            if (ext && _wcsicmp(ext, L".eslock") == 0) continue;

            LogMsg(L"  Locking: %s", fd.cFileName);
            LockEslock(filePath, outDir, password, blockSize, inplace);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
}

static void ProcessEslockEnc(const wchar_t *path, const char *password, u32 blockSize, bool inplace) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        if (!inplace) {
            swprintf(outDir, MAX_PATH, L"%s_lock", path);
            if (GetFileAttributesW(outDir) != INVALID_FILE_ATTRIBUTES) {
                for (int n = 1; n <= 99; n++) {
                    swprintf(outDir, MAX_PATH, L"%s_lock_%02d", path, n);
                    if (GetFileAttributesW(outDir) == INVALID_FILE_ATTRIBUTES) break;
                }
            }
            CreateDirectoryW(outDir, NULL);
        } else {
            wcscpy(outDir, path);
        }

        EslockLockDir(path, outDir, password, blockSize, inplace);
        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"ES Locking%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        LockEslock(path, dir, password, blockSize, inplace);
    }
}

/* -- Process folder/file ------------------------------------- */

static void ProcessWarp(const wchar_t *path, const char *password, int kdf, u32 encSize, bool inplace) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        if (!inplace) {
            /* Create output subfolder */
            swprintf(outDir, MAX_PATH, L"%s\\warped", path);
            CreateDirectoryW(outDir, NULL);
        } else {
            wcscpy(outDir, path);
        }

        LogMsg(L"Warping folder%s: %s", inplace ? L" (in-place)" : L"", path);

        /* Enumerate files */
        wchar_t search[MAX_PATH];
        swprintf(search, MAX_PATH, L"%s\\*", path);
        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(search, &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                /* Skip .ks files */
                const wchar_t *ext = wcsrchr(fd.cFileName, L'.');
                if (ext && _wcsicmp(ext, L".ks") == 0) continue;

                wchar_t filePath[MAX_PATH];
                swprintf(filePath, MAX_PATH, L"%s\\%s", path, fd.cFileName);
                LogMsg(L"  Encrypting: %s", fd.cFileName);
                WarpFile(filePath, outDir, password, kdf, encSize, inplace);
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        /* Single file */
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"Warping file%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        WarpFile(path, dir, password, kdf, encSize, inplace);
    }
}

static void ProcessUnwarp(const wchar_t *path, const char *password, bool inplace) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        if (!inplace) {
            swprintf(outDir, MAX_PATH, L"%s\\unwarped", path);
            CreateDirectoryW(outDir, NULL);
        } else {
            wcscpy(outDir, path);
        }

        LogMsg(L"Unwarping folder%s: %s", inplace ? L" (in-place)" : L"", path);

        wchar_t search[MAX_PATH];
        swprintf(search, MAX_PATH, L"%s\\*.ks", path);
        WIN32_FIND_DATAW fd;
        HANDLE hFind = FindFirstFileW(search, &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                wchar_t filePath[MAX_PATH];
                swprintf(filePath, MAX_PATH, L"%s\\%s", path, fd.cFileName);
                LogMsg(L"  Decrypting: %s", fd.cFileName);
                UnwarpFile(filePath, outDir, password);
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"Unwarping file%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        UnwarpFile(path, dir, password);
    }
}

static void EslockUnlockDir(const wchar_t *path, const wchar_t *outDir,
                            const char *password, bool inplace) {
    LogMsg(L"Unlocking ESLock folder%s: %s", inplace ? L" (in-place)" : L"", path);

    wchar_t search[MAX_PATH];
    swprintf(search, MAX_PATH, L"%s\\*", path);
    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            wchar_t filePath[MAX_PATH];
            swprintf(filePath, MAX_PATH, L"%s\\%s", path, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                wchar_t subOut[MAX_PATH];
                if (!inplace) {
                    swprintf(subOut, MAX_PATH, L"%s\\%s", outDir, fd.cFileName);
                    CreateDirectoryW(subOut, NULL);
                } else {
                    wcscpy(subOut, filePath);
                }
                EslockUnlockDir(filePath, subOut, password, inplace);
                continue;
            }
            const wchar_t *fext = wcsrchr(fd.cFileName, L'.');
            if (!fext || _wcsicmp(fext, L".eslock") != 0) continue;
            LogMsg(L"  Unlocking: %s", fd.cFileName);
            UnlockEslock(filePath, outDir, password, inplace);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
}

static void ProcessEslock(const wchar_t *path, const char *password, bool inplace) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        if (!inplace) {
            swprintf(outDir, MAX_PATH, L"%s_unlock", path);
            if (GetFileAttributesW(outDir) != INVALID_FILE_ATTRIBUTES) {
                for (int n = 1; n <= 99; n++) {
                    swprintf(outDir, MAX_PATH, L"%s_unlock_%02d", path, n);
                    if (GetFileAttributesW(outDir) == INVALID_FILE_ATTRIBUTES) break;
                }
            }
            CreateDirectoryW(outDir, NULL);
        } else {
            wcscpy(outDir, path);
        }

        EslockUnlockDir(path, outDir, password, inplace);
        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"Unlocking ESLock%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        UnlockEslock(path, dir, password, inplace);
    }
}

/* -- Log helper ---------------------------------------------- */

static void LogMsg(const wchar_t *fmt, ...) {
    wchar_t buf[1024];
    va_list args;
    va_start(args, fmt);
    vswprintf(buf, 1024, fmt, args);
    va_end(args);

    /* Append to log edit control */
    int len = GetWindowTextLengthW(g_hLog);
    SendMessageW(g_hLog, EM_SETSEL, len, len);
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)buf);
    SendMessageW(g_hLog, EM_SETSEL, len + (int)wcslen(buf), len + (int)wcslen(buf));
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)L"\r\n");
    SendMessageW(g_hLog, EM_SCROLLCARET, 0, 0);
}

/* -- Layout -------------------------------------------------- */

static void LayoutControls() {
    RECT rc;
    GetClientRect(g_hWnd, &rc);
    int W = rc.right;
    int H = rc.bottom;

    int y = 10;
    int labelW = 80;
    int editW = W - labelW - 20;

    /* Password row */
    MoveWindow(GetDlgItem(g_hWnd, IDC_LABEL_PW), 10, y + 4, labelW, 20, TRUE);
    MoveWindow(g_hEditPw, 10 + labelW, y, editW - 130, 24, TRUE);
    MoveWindow(g_hChkScrypt, W - 140, y + 2, 130, 20, TRUE);
    y += 32;

    /* Encrypt size row */
    MoveWindow(GetDlgItem(g_hWnd, IDC_LABEL_SIZE), 10, y + 4, labelW, 20, TRUE);
    MoveWindow(g_hEditSize, 10 + labelW, y, 120, 24, TRUE);
    MoveWindow(g_hChkInplace, 10 + labelW + 130, y + 2, 150, 20, TRUE);
    y += 32;

    /* Buttons row */
    int btnW = (W - 60) / 5;
    MoveWindow(g_hBtnWarp, 10, y, btnW, 30, TRUE);
    MoveWindow(g_hBtnUnwarp, 20 + btnW, y, btnW, 30, TRUE);
    MoveWindow(g_hBtnEslockEnc, 30 + btnW * 2, y, btnW, 30, TRUE);
    MoveWindow(g_hBtnEslock, 40 + btnW * 3, y, btnW, 30, TRUE);
    MoveWindow(g_hBtnBrowse, 50 + btnW * 4, y, btnW, 30, TRUE);
    y += 38;

    /* Drop label */
    MoveWindow(g_hLabelDrop, 10, y, W - 20, 24, TRUE);
    y += 28;

    /* Log area */
    MoveWindow(g_hLog, 10, y, W - 20, H - y - 10, TRUE);
}

/* -- Window proc --------------------------------------------- */

static std::vector<std::wstring> g_dropPaths;

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE:
        DragAcceptFiles(hWnd, TRUE);
        return 0;

    case WM_SIZE:
        LayoutControls();
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_BTN_BROWSE: {
            CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
            IFileOpenDialog *pDlg = NULL;
            HRESULT hr = CoCreateInstance(__uuidof(FileOpenDialog), NULL, CLSCTX_ALL,
                                          IID_PPV_ARGS(&pDlg));
            if (SUCCEEDED(hr)) {
                DWORD opts = 0;
                pDlg->GetOptions(&opts);
                pDlg->SetOptions(opts | FOS_PICKFOLDERS);
                pDlg->SetTitle(L"Select Folder");
                if (SUCCEEDED(pDlg->Show(hWnd))) {
                    IShellItem *pItem = NULL;
                    if (SUCCEEDED(pDlg->GetResult(&pItem))) {
                        PWSTR pPath = NULL;
                        if (SUCCEEDED(pItem->GetDisplayName(SIGDN_FILESYSPATH, &pPath))) {
                            g_dropPaths.clear();
                            g_dropPaths.push_back(pPath);
                            SetWindowTextW(g_hLabelDrop, pPath);
                            CoTaskMemFree(pPath);
                        }
                        pItem->Release();
                    }
                }
                pDlg->Release();
            }
            CoUninitialize();
            return 0;
        }
        case IDC_BTN_WARP:
        case IDC_BTN_UNWARP:
        case IDC_BTN_ESLOCK:
        case IDC_BTN_ESLOCK_ENC: {
            if (g_dropPaths.empty()) {
                MessageBoxW(hWnd, L"Drag a file/folder or click Browse first.", APP_TITLE, MB_ICONWARNING);
                return 0;
            }
            /* Get password */
            wchar_t wpw[256] = { 0 };
            GetWindowTextW(g_hEditPw, wpw, 256);
            std::string pw = WideToUtf8(wpw);

            if (pw.empty() && LOWORD(wParam) != IDC_BTN_ESLOCK) {
                MessageBoxW(hWnd, L"Password is required.", APP_TITLE, MB_ICONWARNING);
                return 0;
            }

            int kdf = (SendMessageW(g_hChkScrypt, BM_GETCHECK, 0, 0) == BST_CHECKED) ? KDF_SCRYPT : KDF_SHA256;
            bool inplace = (SendMessageW(g_hChkInplace, BM_GETCHECK, 0, 0) == BST_CHECKED);

            wchar_t szSize[32] = { 0 };
            GetWindowTextW(g_hEditSize, szSize, 32);
            u32 encSize = (u32)_wtoi(szSize);
            if (encSize == 0) encSize = DEFAULT_ENCRYPT_SIZE;

            for (size_t i = 0; i < g_dropPaths.size(); i++) {
                if (LOWORD(wParam) == IDC_BTN_WARP) {
                    ProcessWarp(g_dropPaths[i].c_str(), pw.c_str(), kdf, encSize, inplace);
                } else if (LOWORD(wParam) == IDC_BTN_UNWARP) {
                    ProcessUnwarp(g_dropPaths[i].c_str(), pw.c_str(), inplace);
                } else if (LOWORD(wParam) == IDC_BTN_ESLOCK_ENC) {
                    ProcessEslockEnc(g_dropPaths[i].c_str(), pw.c_str(), encSize, inplace);
                } else {
                    ProcessEslock(g_dropPaths[i].c_str(), pw.c_str(), inplace);
                }
            }
            SecureZeroMemory(wpw, sizeof(wpw));
            return 0;
        }
        case IDM_OPEN: {
            wchar_t pathBuf[4096] = { 0 };
            OPENFILENAMEW ofn = { sizeof(ofn) };
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = L"All Files\0*.*\0";
            ofn.lpstrFile = pathBuf;
            ofn.nMaxFile = 4096;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
            if (GetOpenFileNameW(&ofn)) {
                g_dropPaths.clear();
                if (pathBuf[ofn.nFileOffset - 1] == L'\0') {
                    std::wstring dir = pathBuf;
                    wchar_t *p = pathBuf + ofn.nFileOffset;
                    while (*p) {
                        wchar_t full[MAX_PATH];
                        swprintf(full, MAX_PATH, L"%s\\%s", dir.c_str(), p);
                        g_dropPaths.push_back(full);
                        p += wcslen(p) + 1;
                    }
                } else {
                    g_dropPaths.push_back(pathBuf);
                }
                wchar_t label[256];
                swprintf(label, 256, L"%zu file(s) selected", g_dropPaths.size());
                SetWindowTextW(g_hLabelDrop, g_dropPaths.size() == 1 ? g_dropPaths[0].c_str() : label);
            }
            return 0;
        }
        case IDM_ABOUT:
            MessageBoxW(hWnd, L"KWarp v" APP_VERSION L"\nFile Stealth Encryption + ESLock Decryptor\n(c) 2026 Kindway",
                        APP_TITLE, MB_ICONINFORMATION);
            return 0;
        case IDM_EXIT:
            DestroyWindow(hWnd);
            return 0;
        }
        break;

    case WM_DROPFILES: {
        HDROP hDrop = (HDROP)wParam;
        UINT count = DragQueryFileW(hDrop, 0xFFFFFFFF, NULL, 0);
        g_dropPaths.clear();
        for (UINT i = 0; i < count; i++) {
            wchar_t path[MAX_PATH];
            DragQueryFileW(hDrop, i, path, MAX_PATH);
            g_dropPaths.push_back(path);
        }
        DragFinish(hDrop);
        if (count == 1) {
            SetWindowTextW(g_hLabelDrop, g_dropPaths[0].c_str());
            LogMsg(L"Loaded: %s", g_dropPaths[0].c_str());
        } else {
            wchar_t label[256];
            swprintf(label, 256, L"%u file(s) loaded", count);
            SetWindowTextW(g_hLabelDrop, label);
            LogMsg(L"Loaded %u file(s)", count);
            for (UINT i = 0; i < count; i++)
                LogMsg(L"  %s", g_dropPaths[i].c_str());
        }
        return 0;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lParam;
        mmi->ptMinTrackSize.x = 550;
        mmi->ptMinTrackSize.y = 400;
        return 0;
    }

    case WM_DESTROY:
        if (g_hFont) DeleteObject(g_hFont);
        if (g_hFontMono) DeleteObject(g_hFontMono);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* -- Entry point --------------------------------------------- */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmdLine, int cmdShow) {
    (void)hPrev;
    g_hInst = hInst;

    InitCommonControls();

    g_hFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_hFontMono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");

    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"KWarpClass";
    RegisterClassExW(&wc);

    /* Menu */
    HMENU hMenu = CreateMenu();
    HMENU hFile = CreatePopupMenu();
    AppendMenuW(hFile, MF_STRING, IDM_OPEN, L"&Open...\tCtrl+O");
    AppendMenuW(hFile, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hFile, MF_STRING, IDM_EXIT, L"E&xit");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hFile, L"&File");
    HMENU hHelp = CreatePopupMenu();
    AppendMenuW(hHelp, MF_STRING, IDM_ABOUT, L"&About");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hHelp, L"&Help");

    int winW = 750, winH = 520;
    int scrW = GetSystemMetrics(SM_CXSCREEN);
    int scrH = GetSystemMetrics(SM_CYSCREEN);
    g_hWnd = CreateWindowExW(WS_EX_ACCEPTFILES, L"KWarpClass", APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        (scrW - winW) / 2, (scrH - winH) / 2, winW, winH,
        NULL, hMenu, hInst, NULL);

    /* Password label */
    CreateWindowExW(0, L"STATIC", L"Password:",
        WS_CHILD | WS_VISIBLE, 0, 0, 80, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_LABEL_PW, hInst, NULL);

    /* Password edit */
    g_hEditPw = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | ES_PASSWORD | ES_AUTOHSCROLL,
        0, 0, 200, 24, g_hWnd, (HMENU)(UINT_PTR)IDC_EDIT_PW, hInst, NULL);

    /* Scrypt checkbox */
    g_hChkScrypt = CreateWindowExW(0, L"BUTTON", L"Strong KDF (slow)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 130, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_SCRYPT, hInst, NULL);
    SendMessageW(g_hChkScrypt, BM_SETCHECK, BST_CHECKED, 0);

    /* Encrypt size label */
    CreateWindowExW(0, L"STATIC", L"Head size:",
        WS_CHILD | WS_VISIBLE, 0, 0, 80, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_LABEL_SIZE, hInst, NULL);

    /* Encrypt size edit */
    g_hEditSize = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1024",
        WS_CHILD | WS_VISIBLE | ES_NUMBER | ES_AUTOHSCROLL,
        0, 0, 120, 24, g_hWnd, (HMENU)(UINT_PTR)IDC_EDIT_SIZE, hInst, NULL);

    /* In-place checkbox */
    g_hChkInplace = CreateWindowExW(0, L"BUTTON", L"In-place (same dir)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 150, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_INPLACE, hInst, NULL);

    /* Buttons */
    g_hBtnWarp = CreateWindowExW(0, L"BUTTON", L"Warp (Encrypt)",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 100, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_WARP, hInst, NULL);

    g_hBtnUnwarp = CreateWindowExW(0, L"BUTTON", L"Unwarp (Decrypt)",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 100, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_UNWARP, hInst, NULL);

    g_hBtnEslockEnc = CreateWindowExW(0, L"BUTTON", L"ES Lock",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 100, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_ESLOCK_ENC, hInst, NULL);

    g_hBtnEslock = CreateWindowExW(0, L"BUTTON", L"Unlock .eslock",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 100, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_ESLOCK, hInst, NULL);

    g_hBtnBrowse = CreateWindowExW(0, L"BUTTON", L"Folder",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 100, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_BROWSE, hInst, NULL);

    /* Drop label */
    g_hLabelDrop = CreateWindowExW(0, L"STATIC", L"Drag file or folder here, or click Browse",
        WS_CHILD | WS_VISIBLE | SS_CENTER | SS_PATHELLIPSIS,
        0, 0, 200, 24, g_hWnd, (HMENU)(UINT_PTR)IDC_LABEL_DROP, hInst, NULL);

    /* Log area */
    g_hLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
        0, 0, 200, 200, g_hWnd, (HMENU)(UINT_PTR)IDC_LOG, hInst, NULL);

    /* Set fonts */
    EnumChildWindows(g_hWnd, [](HWND h, LPARAM lp) -> BOOL {
        SendMessageW(h, WM_SETFONT, lp, TRUE);
        return TRUE;
    }, (LPARAM)g_hFont);
    SendMessageW(g_hLog, WM_SETFONT, (WPARAM)g_hFontMono, TRUE);

    LayoutControls();
    ShowWindow(g_hWnd, cmdShow);
    UpdateWindow(g_hWnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
