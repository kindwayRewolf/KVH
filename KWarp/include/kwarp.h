/*
 * kwarp.h - KWarp Library Public API
 *
 * Provides AES-256-GCM file encryption (KvhWarp) and AES-128-CFB (ESLock)
 * with reusable crypto, format, and batch operations.
 */

#ifndef KWARP_H
#define KWARP_H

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
#include <string>
#include <vector>

/* -- Type Aliases -------------------------------------------- */

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

/* -- Constants ----------------------------------------------- */

#define KWARP_MAGIC_COPY_V2     "KWR2"
#define KWARP_MAGIC_INPLACE_V2  "KWI2"

#define KWARP_KDF_SHA256        0
#define KWARP_KDF_SCRYPT        1

#define KWARP_DEFAULT_ENCRYPT_SIZE  1024
#define KWARP_MAX_FILE_SIZE         (512ULL * 1024 * 1024)

#define KWARP_DEFAULT_EXT       L".ks"
#define KWARP_ENCRYPT_LOG       L"Encrypt.log"
#define KWARP_FOLDER_MAP        L".kvh_folders.map"

#define KWARP_SCRYPT_N          65536
#define KWARP_SCRYPT_R          8
#define KWARP_SCRYPT_P          1

/* Compression modes */
#define KWARP_COMPRESS_OFF      0
#define KWARP_COMPRESS_AUTO     1
#define KWARP_COMPRESS_ALL      2

/* Entropy threshold for COMPRESS_AUTO */
#define KWARP_ENTROPY_THRESHOLD 6.8f

/* -- Logging Callback ---------------------------------------- */

typedef void (*KWarpLogFn)(const wchar_t *msg);

void kwarp_set_log(KWarpLogFn fn);
void LogMsg(const wchar_t *fmt, ...);

/* -- Crypto API ---------------------------------------------- */

bool kwarp_sha256(const u8 *data, size_t len, u8 out[32]);
bool kwarp_md5(const u8 *data, size_t len, u8 out[16]);
bool kwarp_random(u8 *buf, size_t len);

bool kwarp_aes_gcm_encrypt(const u8 *key, size_t keyLen,
                           const u8 *nonce, size_t nonceLen,
                           const u8 *plain, size_t plainLen,
                           u8 *cipher, u8 tag[16]);

bool kwarp_aes_gcm_decrypt(const u8 *key, size_t keyLen,
                           const u8 *nonce, size_t nonceLen,
                           const u8 *cipher, size_t cipherLen,
                           const u8 *tag, u8 *plain);

bool kwarp_aes_ecb_block(const u8 *key, size_t keyLen,
                         const u8 in[16], u8 out[16]);

bool kwarp_aes_cfb_decrypt(const u8 *key, size_t keyLen, const u8 *iv,
                           const u8 *cipher, size_t len, u8 *plain);

bool kwarp_aes_cfb_encrypt(const u8 *key, size_t keyLen, const u8 *iv,
                           const u8 *plain, size_t len, u8 *cipher);

bool kwarp_derive_key_sha256(const char *password, const u8 *salt,
                             size_t saltLen, u8 key[32]);

bool kwarp_derive_key_scrypt(const char *password, size_t pwLen,
                             const u8 *salt, size_t saltLen, u8 key[32]);

u32 kwarp_crc32(const u8 *data, size_t len);

/* -- New Crypto Primitives ----------------------------------- */

bool kwarp_aes_ctr_xor(const u8 key[32], const u8 nonce[8],
                       u8 *buf, size_t len);

bool kwarp_aes_ctr_xor_file(const u8 key[32], const u8 nonce[8],
                            HANDLE hFile, u64 start, u64 length,
                            u8 *optSha256Ctx);

bool kwarp_hmac_sha256(const u8 *key, size_t keyLen,
                       const u8 *data, size_t dataLen, u8 out[32]);

bool kwarp_pbkdf2_sha256(const u8 *password, size_t pwLen,
                         const u8 *salt, size_t saltLen,
                         u32 iterations, u8 *key, size_t keyLen);

int kwarp_base64_encode(const u8 *data, size_t dataLen, char *outStr, size_t outSize);

float kwarp_shannon_entropy(const u8 *data, size_t len);

/* -- Compression API ----------------------------------------- */

bool kwarp_zlib_compress(const u8 *in, size_t inLen, u8 *out, size_t *outLen);
bool kwarp_zlib_decompress(const u8 *in, size_t inLen, u8 *out, size_t outBufLen, size_t *outLen);
u64  kwarp_zlib_compress_stream(HANDLE hIn, HANDLE hOut, u64 length);
bool kwarp_zlib_decompress_stream(HANDLE hIn, HANDLE hOut, u64 compLen, u64 origLen);
bool kwarp_should_compress(const wchar_t *filename, u64 fileSize, int mode);

/* -- Enhancement API ----------------------------------------- */

std::string kwarp_generate_auto_password(const wchar_t *filePath);
std::string kwarp_generate_hybrid_password(const char *userPassword, const char *autoPassword);

/* -- Utility API --------------------------------------------- */

std::string kwarp_wide_to_utf8(const wchar_t *wide);
std::wstring kwarp_utf8_to_wide(const char *utf8);
std::string kwarp_bytes_to_hex(const u8 *data, size_t len);
bool kwarp_hex_to_bytes(const char *hex, u8 *out, size_t maxLen, size_t *outLen);

u32 kwarp_read_u32_le(const u8 *p);
u32 kwarp_read_u32_be(const u8 *p);
void kwarp_write_u32_le(u8 *p, u32 v);
void kwarp_write_u32_be(u8 *p, u32 v);
void kwarp_eslock_iv(u8 iv[16]);

/* -- Format API ---------------------------------------------- */

struct KWarpOptions {
    int compressMode;       /* KWARP_COMPRESS_OFF / AUTO / ALL */
    bool enhanced;          /* password enhancement */
    bool encryptTail;       /* encrypt tail region */
    bool obfuscateBody;     /* AES-CTR XOR middle (in-place only) */
    KWarpOptions() : compressMode(KWARP_COMPRESS_OFF), enhanced(false),
                     encryptTail(false), obfuscateBody(false) {}
};

bool kwarp_warp_file(const wchar_t *inputPath, const wchar_t *outputDir,
                     const char *password, int kdf, u32 encryptSize,
                     bool inplace, const wchar_t *ext,
                     const KWarpOptions *opts = NULL,
                     wchar_t *outNameBuf = NULL, size_t outNameBufSize = 0);

bool kwarp_warp_buffer(const u8 *data, size_t dataLen, const wchar_t *outputPath,
                       const char *password, int kdf, const char *origName);

bool kwarp_unwarp_to_buffer(const wchar_t *inputPath, const char *password,
                            u8 **outBuf, size_t *outLen);

bool kwarp_unwarp_file(const wchar_t *inputPath, const wchar_t *outputDir,
                       const char *password);

bool kwarp_unlock_eslock(const wchar_t *inputPath, const wchar_t *outputDir,
                         const char *password, bool inplace);

bool kwarp_lock_eslock(const wchar_t *inputPath, const wchar_t *outputDir,
                       const char *password, u32 blockSize, bool inplace);

/* -- Folder Map API ------------------------------------------ */

struct KWarpMapping {
    std::wstring origName;
    std::wstring newName;
    bool isFolder;
    std::vector<KWarpMapping> children;
};

bool kwarp_write_folder_map(const wchar_t *basePath, const char *password,
                            const std::vector<std::pair<std::string, std::string>> &mappings);

bool kwarp_read_folder_map(const wchar_t *basePath, const char *password,
                           std::vector<std::pair<std::string, std::string>> &mappings);

bool kwarp_restore_subfolders(const wchar_t *basePath, const char *password);

/* -- Batch API ----------------------------------------------- */

void kwarp_process_warp(const wchar_t *path, const char *password,
                        int kdf, u32 encSize, bool inplace, const wchar_t *ext,
                        const KWarpOptions *opts = NULL);

void kwarp_process_unwarp(const wchar_t *path, const char *password,
                          bool scanMagic, const wchar_t *ext);

void kwarp_process_eslock(const wchar_t *path, const char *password, bool inplace);

void kwarp_process_eslock_enc(const wchar_t *path, const char *password,
                              u32 blockSize, bool inplace);

/* -- Timestamp Name Generation ------------------------------- */

std::wstring kwarp_generate_timestamp_name(const wchar_t *dir, const wchar_t *ext);

#endif /* KWARP_H */
