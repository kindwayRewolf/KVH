/*
 * kwarp_crypto.cpp - Cryptographic primitives (BCrypt API)
 */

#include "../include/kwarp.h"
#include <string.h>
#include <math.h>

#pragma comment(lib, "bcrypt.lib")

/* -- Hash Functions ------------------------------------------ */

bool kwarp_sha256(const u8 *data, size_t len, u8 out[32]) {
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

bool kwarp_md5(const u8 *data, size_t len, u8 out[16]) {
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

/* -- Random -------------------------------------------------- */

bool kwarp_random(u8 *buf, size_t len) {
    return BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

/* -- AES-GCM ------------------------------------------------- */

bool kwarp_aes_gcm_encrypt(const u8 *key, size_t keyLen,
                           const u8 *nonce, size_t nonceLen,
                           const u8 *plain, size_t plainLen,
                           u8 *cipher, u8 tag[16]) {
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

bool kwarp_aes_gcm_decrypt(const u8 *key, size_t keyLen,
                           const u8 *nonce, size_t nonceLen,
                           const u8 *cipher, size_t cipherLen,
                           const u8 *tag, u8 *plain) {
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

/* -- AES-ECB (single block, for CFB-128) --------------------- */

bool kwarp_aes_ecb_block(const u8 *key, size_t keyLen, const u8 in[16], u8 out[16]) {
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

/* -- AES-CFB-128 --------------------------------------------- */

bool kwarp_aes_cfb_decrypt(const u8 *key, size_t keyLen, const u8 *iv,
                           const u8 *cipher, size_t len, u8 *plain) {
    u8 feedback[16];
    memcpy(feedback, iv, 16);

    size_t pos = 0;
    while (pos < len) {
        u8 stream[16];
        if (!kwarp_aes_ecb_block(key, keyLen, feedback, stream)) return false;

        size_t blockLen = (len - pos >= 16) ? 16 : (len - pos);
        for (size_t i = 0; i < blockLen; i++) {
            plain[pos + i] = cipher[pos + i] ^ stream[i];
        }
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

bool kwarp_aes_cfb_encrypt(const u8 *key, size_t keyLen, const u8 *iv,
                           const u8 *plain, size_t len, u8 *cipher) {
    u8 feedback[16];
    memcpy(feedback, iv, 16);

    size_t pos = 0;
    while (pos < len) {
        u8 stream[16];
        if (!kwarp_aes_ecb_block(key, keyLen, feedback, stream)) return false;

        size_t blockLen = (len - pos >= 16) ? 16 : (len - pos);
        for (size_t i = 0; i < blockLen; i++) {
            cipher[pos + i] = plain[pos + i] ^ stream[i];
        }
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

bool kwarp_derive_key_sha256(const char *password, const u8 *salt,
                             size_t saltLen, u8 key[32]) {
    /* Match Python: SHA256(password) -- salt is stored in file header for
       metadata purposes but NOT mixed into SHA-256 key derivation. */
    size_t pwLen = strlen(password);
    return kwarp_sha256((const u8 *)password, pwLen, key);
}

/* -- Scrypt implementation (Salsa20/8 core) ------------------ */

static void _salsa20_8_core(u32 B[16]) {
    u32 x[16];
    memcpy(x, B, 64);

    for (int i = 0; i < 8; i += 2) {
        #define R(a,b) (((a) << (b)) | ((a) >> (32-(b))))
        x[ 4] ^= R(x[ 0]+x[12], 7);  x[ 8] ^= R(x[ 4]+x[ 0], 9);
        x[12] ^= R(x[ 8]+x[ 4],13);  x[ 0] ^= R(x[12]+x[ 8],18);
        x[ 9] ^= R(x[ 5]+x[ 1], 7);  x[13] ^= R(x[ 9]+x[ 5], 9);
        x[ 1] ^= R(x[13]+x[ 9],13);  x[ 5] ^= R(x[ 1]+x[13],18);
        x[14] ^= R(x[10]+x[ 6], 7);  x[ 2] ^= R(x[14]+x[10], 9);
        x[ 6] ^= R(x[ 2]+x[14],13);  x[10] ^= R(x[ 6]+x[ 2],18);
        x[ 3] ^= R(x[15]+x[11], 7);  x[ 7] ^= R(x[ 3]+x[15], 9);
        x[11] ^= R(x[ 7]+x[ 3],13);  x[15] ^= R(x[11]+x[ 7],18);

        x[ 1] ^= R(x[ 0]+x[ 3], 7);  x[ 2] ^= R(x[ 1]+x[ 0], 9);
        x[ 3] ^= R(x[ 2]+x[ 1],13);  x[ 0] ^= R(x[ 3]+x[ 2],18);
        x[ 6] ^= R(x[ 5]+x[ 4], 7);  x[ 7] ^= R(x[ 6]+x[ 5], 9);
        x[ 4] ^= R(x[ 7]+x[ 6],13);  x[ 5] ^= R(x[ 4]+x[ 7],18);
        x[11] ^= R(x[10]+x[ 9], 7);  x[ 8] ^= R(x[11]+x[10], 9);
        x[ 9] ^= R(x[ 8]+x[11],13);  x[10] ^= R(x[ 9]+x[ 8],18);
        x[12] ^= R(x[15]+x[14], 7);  x[13] ^= R(x[12]+x[15], 9);
        x[14] ^= R(x[13]+x[12],13);  x[15] ^= R(x[14]+x[13],18);
        #undef R
    }

    for (int i = 0; i < 16; i++) B[i] += x[i];
}

static void _scrypt_block_mix(const u8 *B, u8 *Y, int r) {
    /* B is 2*r 64-byte blocks. Y is output (same size). */
    int blockCount = 2 * r;
    u32 X[16];

    /* X = B[2r-1] */
    memcpy(X, B + (blockCount - 1) * 64, 64);

    for (int i = 0; i < blockCount; i++) {
        /* X = X XOR B[i] */
        const u32 *Bi = (const u32 *)(B + i * 64);
        for (int j = 0; j < 16; j++) X[j] ^= Bi[j];

        _salsa20_8_core(X);

        /* Y[i] = X */
        memcpy(Y + i * 64, X, 64);
    }

    /* Rearrange: even blocks first, then odd blocks */
    u8 *tmp = (u8 *)malloc(blockCount * 64);
    memcpy(tmp, Y, blockCount * 64);
    int half = blockCount / 2;
    for (int i = 0; i < half; i++) {
        memcpy(Y + i * 64, tmp + (2 * i) * 64, 64);
        memcpy(Y + (half + i) * 64, tmp + (2 * i + 1) * 64, 64);
    }
    free(tmp);
}

static void _scrypt_romix(u8 *B, int r, u32 N) {
    size_t blockSize = 128 * (size_t)r; /* 128*r bytes per block */
    u8 *V = (u8 *)malloc((size_t)N * blockSize);
    u8 *Y = (u8 *)malloc(blockSize);
    if (!V || !Y) { free(V); free(Y); return; }

    /* Step 1: V[0] = B, V[i] = BlockMix(V[i-1]) */
    memcpy(V, B, blockSize);
    for (u32 i = 1; i < N; i++) {
        _scrypt_block_mix(V + (i - 1) * blockSize, V + i * blockSize, r);
    }

    /* Step 2: B = BlockMix(V[N-1]) */
    _scrypt_block_mix(V + (N - 1) * blockSize, B, r);

    /* Step 3: for i=0..N-1: j = Integerify(B) mod N; B = BlockMix(B XOR V[j]) */
    for (u32 i = 0; i < N; i++) {
        /* Integerify: last 64-byte block of B, interpreted as little-endian u64, mod N */
        u32 j = *(u32 *)(B + blockSize - 64) & (N - 1);

        /* B = B XOR V[j] */
        const u8 *Vj = V + (size_t)j * blockSize;
        for (size_t k = 0; k < blockSize; k++) B[k] ^= Vj[k];

        _scrypt_block_mix(B, Y, r);
        memcpy(B, Y, blockSize);
    }

    SecureZeroMemory(V, (size_t)N * blockSize);
    free(V);
    free(Y);
}

bool kwarp_derive_key_scrypt(const char *password, size_t pwLen,
                             const u8 *salt, size_t saltLen, u8 key[32]) {
    /* Parameters matching Python: N=65536, r=8, p=1 */
    const u32 N = 65536;
    const int r = 8;
    const int p = 1;
    size_t blockSize = 128 * (size_t)r; /* 1024 bytes */

    /* Step 1: B = PBKDF2-HMAC-SHA256(password, salt, 1, p*128*r) */
    u8 *B = (u8 *)malloc(p * blockSize);
    if (!B) return false;

    if (!kwarp_pbkdf2_sha256((const u8 *)password, pwLen, salt, saltLen, 1, B, p * blockSize)) {
        free(B);
        return false;
    }

    /* Step 2: For each block, apply ROMix */
    for (int i = 0; i < p; i++) {
        _scrypt_romix(B + i * blockSize, r, N);
    }

    /* Step 3: output = PBKDF2-HMAC-SHA256(password, B, 1, 32) */
    bool ok = kwarp_pbkdf2_sha256((const u8 *)password, pwLen, B, p * blockSize, 1, key, 32);

    SecureZeroMemory(B, p * blockSize);
    free(B);
    return ok;
}

/* -- CRC32 --------------------------------------------------- */

u32 kwarp_crc32(const u8 *data, size_t len) {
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

/* -- AES-CTR via ECB ----------------------------------------- */

bool kwarp_aes_ctr_xor(const u8 key[32], const u8 nonce[8],
                       u8 *buf, size_t len) {
    u8 iv[16];
    memcpy(iv, nonce, 8);
    memset(iv + 8, 0, 8);

    size_t pos = 0;
    while (pos < len) {
        u8 stream[16];
        if (!kwarp_aes_ecb_block(key, 32, iv, stream)) return false;

        size_t blockLen = (len - pos >= 16) ? 16 : (len - pos);
        for (size_t i = 0; i < blockLen; i++)
            buf[pos + i] ^= stream[i];
        pos += blockLen;

        /* Increment counter (big-endian in bytes 8..15) */
        for (int i = 15; i >= 8; i--) {
            if (++iv[i] != 0) break;
        }
    }
    return true;
}

bool kwarp_aes_ctr_xor_file(const u8 key[32], const u8 nonce[8],
                            HANDLE hFile, u64 start, u64 length,
                            u8 *optSha256Ctx) {
    /* optSha256Ctx: if non-NULL, treated as a BCrypt HASH_HANDLE pointer
     * that gets fed plaintext BEFORE XOR (warp direction).
     * Pass NULL during unwarp. */
    BCRYPT_HASH_HANDLE hHash = (BCRYPT_HASH_HANDLE)optSha256Ctx;

    u8 iv[16];
    memcpy(iv, nonce, 8);
    memset(iv + 8, 0, 8);

    const size_t CHUNK = 4 * 1024 * 1024; /* 4 MB */
    u8 *chunk = (u8 *)malloc(CHUNK);
    if (!chunk) return false;

    LARGE_INTEGER li;
    u64 remaining = length;
    u64 pos = start;
    bool ok = true;

    while (remaining > 0) {
        size_t toRead = (remaining > CHUNK) ? CHUNK : (size_t)remaining;

        li.QuadPart = (LONGLONG)pos;
        SetFilePointerEx(hFile, li, NULL, FILE_BEGIN);

        DWORD bytesRead = 0;
        if (!ReadFile(hFile, chunk, (DWORD)toRead, &bytesRead, NULL) || bytesRead != (DWORD)toRead) {
            ok = false; break;
        }

        /* Hash plaintext before XOR if requested */
        if (hHash) BCryptHashData(hHash, chunk, (ULONG)toRead, 0);

        /* XOR with CTR keystream */
        size_t bpos = 0;
        while (bpos < toRead) {
            u8 stream[16];
            if (!kwarp_aes_ecb_block(key, 32, iv, stream)) { ok = false; break; }
            size_t blockLen = (toRead - bpos >= 16) ? 16 : (toRead - bpos);
            for (size_t i = 0; i < blockLen; i++)
                chunk[bpos + i] ^= stream[i];
            bpos += blockLen;
            for (int i = 15; i >= 8; i--) { if (++iv[i] != 0) break; }
        }
        if (!ok) break;

        /* Write back */
        li.QuadPart = (LONGLONG)pos;
        SetFilePointerEx(hFile, li, NULL, FILE_BEGIN);
        DWORD written = 0;
        if (!WriteFile(hFile, chunk, (DWORD)toRead, &written, NULL) || written != (DWORD)toRead) {
            ok = false; break;
        }

        pos += toRead;
        remaining -= toRead;
    }

    SecureZeroMemory(chunk, CHUNK);
    free(chunk);
    return ok;
}

/* -- HMAC-SHA256 --------------------------------------------- */

bool kwarp_hmac_sha256(const u8 *key, size_t keyLen,
                       const u8 *data, size_t dataLen, u8 out[32]) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, NULL, 0, (PUCHAR)key, (ULONG)keyLen, 0) == 0) {
            BCryptHashData(hHash, (PUCHAR)data, (ULONG)dataLen, 0);
            BCryptFinishHash(hHash, out, 32, 0);
            ok = true;
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

/* -- PBKDF2-SHA256 (general) --------------------------------- */

bool kwarp_pbkdf2_sha256(const u8 *password, size_t pwLen,
                         const u8 *salt, size_t saltLen,
                         u32 iterations, u8 *key, size_t keyLen) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        NTSTATUS status = BCryptDeriveKeyPBKDF2(hAlg, (PUCHAR)password, (ULONG)pwLen,
                                                 (PUCHAR)salt, (ULONG)saltLen,
                                                 iterations, key, (ULONG)keyLen, 0);
        ok = (status == 0);
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return ok;
}

/* -- Base64 Encode ------------------------------------------- */

static const char _b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int kwarp_base64_encode(const u8 *data, size_t dataLen, char *outStr, size_t outSize) {
    size_t needed = ((dataLen + 2) / 3) * 4 + 1;
    if (outSize < needed) return -1;

    size_t i = 0, o = 0;
    while (i < dataLen) {
        u32 a = data[i++];
        u32 b = (i < dataLen) ? data[i++] : 0;
        u32 c = (i < dataLen) ? data[i++] : 0;
        u32 triple = (a << 16) | (b << 8) | c;

        outStr[o++] = _b64_table[(triple >> 18) & 0x3F];
        outStr[o++] = _b64_table[(triple >> 12) & 0x3F];
        outStr[o++] = (i > dataLen + 1) ? '=' : _b64_table[(triple >> 6) & 0x3F];
        outStr[o++] = (i > dataLen) ? '=' : _b64_table[triple & 0x3F];
    }
    outStr[o] = '\0';
    return (int)o;
}

/* -- Shannon Entropy ----------------------------------------- */

float kwarp_shannon_entropy(const u8 *data, size_t len) {
    if (len == 0) return 0.0f;

    u32 counts[256] = { 0 };
    for (size_t i = 0; i < len; i++)
        counts[data[i]]++;

    float entropy = 0.0f;
    float n = (float)len;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        float p = (float)counts[i] / n;
        entropy -= p * (float)(log((double)p) / log(2.0));
    }
    return entropy;
}
