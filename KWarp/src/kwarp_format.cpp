/*
 * kwarp_format.cpp - File format operations (Warp/Unwarp/ESLock)
 */

#include "../include/kwarp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -- JSON helper: simple sprintf-based builder --------------- */

static void _json_append(std::string &js, const char *key, const char *val) {
    char buf[512];
    sprintf(buf, "\"%s\":\"%s\"", key, val);
    if (js.size() > 1) js += ",";
    js += buf;
}
static void _json_append_int(std::string &js, const char *key, long long val) {
    char buf[128];
    sprintf(buf, "\"%s\":%lld", key, val);
    if (js.size() > 1) js += ",";
    js += buf;
}
static void _json_append_bool(std::string &js, const char *key, bool val) {
    char buf[128];
    sprintf(buf, "\"%s\":%s", key, val ? "true" : "false");
    if (js.size() > 1) js += ",";
    js += buf;
}
static void _json_append_null(std::string &js, const char *key) {
    char buf[128];
    sprintf(buf, "\"%s\":null", key);
    if (js.size() > 1) js += ",";
    js += buf;
}

/* Simple JSON value parser */
static bool _json_get_str(const char *json, const char *key, char *out, size_t outSize) {
    char search[128];
    sprintf(search, "\"%s\":", key);
    const char *p = strstr(json, search);
    if (!p) return false;
    p += strlen(search);
    while (*p == ' ' || *p == '\t') p++; /* skip whitespace */
    if (*p != '"') return false;
    p++;
    const char *end = strchr(p, '"');
    if (!end) return false;
    size_t len = end - p;
    if (len >= outSize) len = outSize - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}
static long long _json_get_int(const char *json, const char *key, long long def) {
    char search[128];
    sprintf(search, "\"%s\":", key);
    const char *p = strstr(json, search);
    if (!p) return def;
    p += strlen(search);
    while (*p == ' ' || *p == '\t') p++; /* skip whitespace */
    if (*p == 'n') return def; /* null */
    return strtoll(p, NULL, 10);
}
static bool _json_get_bool(const char *json, const char *key, bool def) {
    char search[128];
    sprintf(search, "\"%s\":", key);
    const char *p = strstr(json, search);
    if (!p) return def;
    p += strlen(search);
    while (*p == ' ' || *p == '\t') p++; /* skip whitespace */
    if (*p == 'n') return def; /* null */
    return (*p == 't');
}

/* -- KvhWarp v2 Encrypt -------------------------------------- */

bool kwarp_warp_file(const wchar_t *inputPath, const wchar_t *outputDir,
                     const char *password, int kdf, u32 encryptSize,
                     bool inplace, const wchar_t *ext,
                     const KWarpOptions *opts,
                     wchar_t *outNameBuf, size_t outNameBufSize) {
    KWarpOptions defaultOpts;
    if (!opts) opts = &defaultOpts;

    /* In-place + compression: fallback to copy (compression changes file size) */
    bool useInplace = inplace;
    if (useInplace && opts->compressMode != KWARP_COMPRESS_OFF) {
        useInplace = false; /* fallback to copy mode */
    }

    HANDLE hf = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot open input file");
        return false;
    }

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    u64 fsize = fileSize.QuadPart;

    if (fsize > KWARP_MAX_FILE_SIZE) {
        LogMsg(L"  ERROR: File too large (max 512 MB)");
        CloseHandle(hf);
        return false;
    }

    /* Get original filename */
    const wchar_t *fname = wcsrchr(inputPath, L'\\');
    if (!fname) fname = wcsrchr(inputPath, L'/');
    fname = fname ? fname + 1 : inputPath;
    std::string origName = kwarp_wide_to_utf8(fname);

    /* Generate salt -- match Python convention:
       SHA-256 mode: all zeros (salt not used in key derivation)
       Scrypt mode: random 16 bytes */
    u8 salt[16];
    if (kdf == KWARP_KDF_SCRYPT) {
        kwarp_random(salt, 16);
    } else {
        memset(salt, 0, 16);
    }

    /* Determine encryption keys */
    u8 metaKey[32]; /* key for metadata encryption (always from user password) */
    u8 key[32];     /* key for head/tail data encryption */
    std::string autoPassword;
    std::string hybridPassword;
    std::string encryptedAutoPwHex;

    /* Meta key: always derived from user password */
    if (kdf == KWARP_KDF_SCRYPT) {
        if (!kwarp_derive_key_scrypt(password, strlen(password), salt, 16, metaKey)) {
            LogMsg(L"  ERROR: Key derivation failed");
            CloseHandle(hf);
            return false;
        }
    } else {
        if (!kwarp_derive_key_sha256(password, salt, 16, metaKey)) {
            LogMsg(L"  ERROR: Key derivation failed");
            CloseHandle(hf);
            return false;
        }
    }

    if (opts->enhanced) {
        autoPassword = kwarp_generate_auto_password(inputPath);
        if (password && password[0]) {
            hybridPassword = kwarp_generate_hybrid_password(password, autoPassword.c_str());
        } else {
            hybridPassword = autoPassword;
        }
        /* Derive data key from hybrid password */
        if (kdf == KWARP_KDF_SCRYPT) {
            kwarp_derive_key_scrypt(hybridPassword.c_str(), hybridPassword.size(), salt, 16, key);
        } else {
            kwarp_derive_key_sha256(hybridPassword.c_str(), salt, 16, key);
        }
        /* Encrypt auto-password for storage in metadata (AES-GCM with metaKey) */
        u8 autoSaltBuf[32];
        {
            u8 tmp[48]; /* salt(16) + "auto_password_salt" */
            memcpy(tmp, salt, 16);
            memcpy(tmp + 16, "auto_password_salt", 18);
            kwarp_sha256(tmp, 34, autoSaltBuf);
        }
        u8 autoKey[32];
        if (kdf == KWARP_KDF_SCRYPT) {
            kwarp_derive_key_scrypt(password, strlen(password), autoSaltBuf, 16, autoKey);
        } else {
            kwarp_derive_key_sha256(password, autoSaltBuf, 16, autoKey);
        }
        u8 apNonce[12]; kwarp_random(apNonce, 12);
        u8 apTag[16];
        size_t apLen = autoPassword.size();
        u8 *apCipher = (u8 *)malloc(apLen);
        kwarp_aes_gcm_encrypt(autoKey, 32, apNonce, 12,
                              (u8 *)autoPassword.c_str(), apLen, apCipher, apTag);
        /* Format: nonce(12) + tag(16) + ciphertext */
        u8 apBlob[128];
        memcpy(apBlob, apNonce, 12);
        memcpy(apBlob + 12, apTag, 16);
        memcpy(apBlob + 28, apCipher, apLen);
        encryptedAutoPwHex = kwarp_bytes_to_hex(apBlob, 28 + apLen);
        free(apCipher);
        SecureZeroMemory(autoKey, 32);
    } else {
        /* Non-enhanced: data key = meta key */
        memcpy(key, metaKey, 32);
    }

    /* Determine head/tail sizes */
    u32 headSize = encryptSize;
    if (headSize > fsize) headSize = (u32)fsize;

    bool doTail = opts->encryptTail && (fsize >= 2 * (u64)headSize);
    u64 middleSize = doTail ? (fsize - 2 * (u64)headSize) : (fsize - headSize);

    /* Decide compression */
    bool doCompress = kwarp_should_compress(fname, fsize, opts->compressMode);

    /* Read head */
    u8 *headData = (u8 *)malloc(headSize);
    DWORD rd;
    SetFilePointer(hf, 0, NULL, FILE_BEGIN);
    ReadFile(hf, headData, headSize, &rd, NULL);

    /* Compress head (per-segment opt-out) */
    const char *headAlgo = NULL;
    u32 headDiskSize = headSize;
    u8 *headCompressed = NULL;
    if (doCompress) {
        size_t compBufLen = headSize + headSize / 10 + 128;
        headCompressed = (u8 *)malloc(compBufLen);
        size_t compLen = compBufLen;
        if (kwarp_zlib_compress(headData, headSize, headCompressed, &compLen) && compLen < headSize) {
            headAlgo = "zlib";
            headDiskSize = (u32)compLen;
            /* Use compressed data for encryption */
            free(headData);
            headData = headCompressed;
            headCompressed = NULL;
        } else {
            free(headCompressed);
            headCompressed = NULL;
        }
    }

    /* Encrypt head */
    u8 nonce[12]; kwarp_random(nonce, 12);
    u8 tag[16];
    u8 *encHead = (u8 *)malloc(headDiskSize);
    if (!kwarp_aes_gcm_encrypt(key, 32, nonce, 12, headData, headDiskSize, encHead, tag)) {
        LogMsg(L"  ERROR: Encryption failed");
        free(headData); free(encHead); CloseHandle(hf);
        SecureZeroMemory(key, 32);
        return false;
    }
    free(headData);

    /* Read and optionally compress tail */
    u8 *tailData = NULL;
    u8 *encTail = NULL;
    u8 tailNonce[12], tailTag[16];
    const char *tailAlgo = NULL;
    u32 tailDiskSize = 0;
    if (doTail) {
        tailDiskSize = headSize;
        tailData = (u8 *)malloc(headSize);
        LARGE_INTEGER seekPos;
        seekPos.QuadPart = (LONGLONG)(fsize - headSize);
        SetFilePointerEx(hf, seekPos, NULL, FILE_BEGIN);
        ReadFile(hf, tailData, headSize, &rd, NULL);

        if (doCompress) {
            size_t compBufLen = headSize + headSize / 10 + 128;
            u8 *tailComp = (u8 *)malloc(compBufLen);
            size_t compLen = compBufLen;
            if (kwarp_zlib_compress(tailData, headSize, tailComp, &compLen) && compLen < headSize) {
                tailAlgo = "zlib";
                tailDiskSize = (u32)compLen;
                free(tailData);
                tailData = tailComp;
            } else {
                free(tailComp);
            }
        }

        kwarp_random(tailNonce, 12);
        encTail = (u8 *)malloc(tailDiskSize);
        kwarp_aes_gcm_encrypt(key, 32, tailNonce, 12, tailData, tailDiskSize, encTail, tailTag);
        free(tailData);
    }

    /* Compress middle to temp file (streaming) */
    const char *middleAlgo = NULL;
    u64 middleDiskSize = middleSize;
    wchar_t tempPath[MAX_PATH] = { 0 };
    HANDLE hTemp = INVALID_HANDLE_VALUE;

    if (doCompress && middleSize > 0) {
        /* Create temp file for compressed middle */
        wchar_t tempDir[MAX_PATH];
        wcscpy(tempDir, inputPath);
        wchar_t *sl = wcsrchr(tempDir, L'\\');
        if (sl) *sl = L'\0';
        swprintf(tempPath, MAX_PATH, L"%s\\_kwarp_mid.tmp", tempDir);

        hTemp = CreateFileW(tempPath, GENERIC_WRITE | GENERIC_READ, 0, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (hTemp != INVALID_HANDLE_VALUE) {
            /* Position input at middle start */
            LARGE_INTEGER seekPos;
            seekPos.QuadPart = (LONGLONG)headSize;
            SetFilePointerEx(hf, seekPos, NULL, FILE_BEGIN);

            u64 compSize = kwarp_zlib_compress_stream(hf, hTemp, middleSize);
            if (compSize > 0 && compSize < middleSize) {
                middleAlgo = "zlib";
                middleDiskSize = compSize;
            } else {
                /* Compression bloated -- discard temp, use raw */
                CloseHandle(hTemp);
                hTemp = INVALID_HANDLE_VALUE;
                DeleteFileW(tempPath);
                tempPath[0] = L'\0';
            }
        }
    }

    /* Build metadata JSON */
    std::string metaJson = "{";
    _json_append(metaJson, "orig_name", origName.c_str());
    _json_append_int(metaJson, "orig_size", (long long)fsize);
    _json_append_int(metaJson, "kdf", kdf);
    _json_append(metaJson, "salt", kwarp_bytes_to_hex(salt, 16).c_str());
    _json_append_int(metaJson, "encrypt_size", headSize);
    /* Compression fields */
    if (doCompress) _json_append(metaJson, "compress_algo", "zlib");
    else _json_append_null(metaJson, "compress_algo");
    if (headAlgo) { _json_append(metaJson, "head_algo", headAlgo); _json_append_int(metaJson, "head_disk_size", headDiskSize); }
    else { _json_append_null(metaJson, "head_algo"); _json_append_null(metaJson, "head_disk_size"); }
    if (tailAlgo) { _json_append(metaJson, "tail_algo", tailAlgo); _json_append_int(metaJson, "tail_disk_size", tailDiskSize); }
    else { _json_append_null(metaJson, "tail_algo"); _json_append_null(metaJson, "tail_disk_size"); }
    if (middleAlgo) {
        _json_append(metaJson, "middle_algo", middleAlgo);
        _json_append_int(metaJson, "middle_orig_size", (long long)middleSize);
        _json_append_int(metaJson, "middle_disk_size", (long long)middleDiskSize);
    } else {
        _json_append_null(metaJson, "middle_algo"); _json_append_null(metaJson, "middle_orig_size"); _json_append_null(metaJson, "middle_disk_size");
    }
    /* Enhancement */
    _json_append_bool(metaJson, "enhanced", opts->enhanced);
    if (opts->enhanced) {
        _json_append(metaJson, "enhancement_version", "v1");
        _json_append(metaJson, "encrypted_auto_password", encryptedAutoPwHex.c_str());
    } else {
        _json_append_null(metaJson, "enhancement_version");
        _json_append_null(metaJson, "encrypted_auto_password");
    }
    /* Tail */
    _json_append_bool(metaJson, "encrypt_tail", doTail);
    /* Body obfuscation (in-place only, will be set after XOR pass if applicable) */
    bool doBodyObfuscate = useInplace && opts->obfuscateBody && middleSize > 0;
    u8 preBodyNonce[8] = { 0 };
    if (doBodyObfuscate) kwarp_random(preBodyNonce, 8);
    _json_append_bool(metaJson, "body_obfuscated", doBodyObfuscate);
    if (doBodyObfuscate) {
        _json_append(metaJson, "body_nonce", kwarp_bytes_to_hex(preBodyNonce, 8).c_str());
    } else {
        _json_append_null(metaJson, "body_nonce");
    }
    _json_append_null(metaJson, "body_sha256");
    metaJson += "}";

    /* Encrypt metadata (using metaKey = user password derived) */
    u8 metaNonce[12]; kwarp_random(metaNonce, 12);
    u8 metaTag[16];
    size_t metaLen = metaJson.size();
    u8 *encMeta = (u8 *)malloc(metaLen);
    kwarp_aes_gcm_encrypt(metaKey, 32, metaNonce, 12, (u8 *)metaJson.c_str(), metaLen, encMeta, metaTag);

    /* Output path */
    const wchar_t *useExt = (ext && ext[0]) ? ext : KWARP_DEFAULT_EXT;
    wchar_t outPath[MAX_PATH];
    wchar_t outName[MAX_PATH];
    {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        u64 ns = ((u64)ft.dwHighDateTime << 32 | ft.dwLowDateTime) * 100;
        swprintf(outName, MAX_PATH, L"%llu%s", ns, useExt);
    }
    if (useInplace) {
        wcscpy(outPath, inputPath);
        wchar_t *sl = wcsrchr(outPath, L'\\');
        if (sl) wcscpy(sl + 1, outName);
        else wcscpy(outPath, outName);
    } else {
        swprintf(outPath, MAX_PATH, L"%s\\%s", outputDir, outName);
    }

    /* For in-place mode, read middle into memory before truncating */
    u8 *middleBuf = NULL;
    if (useInplace && middleSize > 0 && !middleAlgo) {
        middleBuf = (u8 *)malloc((size_t)middleSize);
        LARGE_INTEGER seekPos;
        seekPos.QuadPart = (LONGLONG)headSize;
        SetFilePointerEx(hf, seekPos, NULL, FILE_BEGIN);
        DWORD midRd;
        ReadFile(hf, middleBuf, (DWORD)middleSize, &midRd, NULL);
    }

    /* Write output */
    CloseHandle(hf); /* Done reading input */
    HANDLE hOut;
    if (useInplace) {
        hOut = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    } else {
        hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hOut == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot create output file");
        free(encHead); free(encMeta); if (encTail) free(encTail);
        if (hTemp != INVALID_HANDLE_VALUE) CloseHandle(hTemp);
        SecureZeroMemory(key, 32);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, useInplace ? KWARP_MAGIC_INPLACE_V2 : KWARP_MAGIC_COPY_V2, 4, &wr, NULL);
    u8 kdfByte = (u8)kdf;
    WriteFile(hOut, &kdfByte, 1, &wr, NULL);
    WriteFile(hOut, salt, 16, &wr, NULL);
    WriteFile(hOut, metaNonce, 12, &wr, NULL);
    WriteFile(hOut, metaTag, 16, &wr, NULL);
    u8 metaLenBytes[4];
    kwarp_write_u32_le(metaLenBytes, (u32)metaLen);
    WriteFile(hOut, metaLenBytes, 4, &wr, NULL);
    WriteFile(hOut, encMeta, (DWORD)metaLen, &wr, NULL);
    WriteFile(hOut, nonce, 12, &wr, NULL);
    WriteFile(hOut, tag, 16, &wr, NULL);
    WriteFile(hOut, encHead, headDiskSize, &wr, NULL);

    /* Stream middle */
    if (middleSize > 0) {
        if (middleAlgo && hTemp != INVALID_HANDLE_VALUE) {
            /* Copy compressed middle from temp */
            LARGE_INTEGER seekZero = { 0 };
            SetFilePointerEx(hTemp, seekZero, NULL, FILE_BEGIN);
            const DWORD CHUNK = 64 * 1024;
            u8 *buf = (u8 *)malloc(CHUNK);
            u64 rem = middleDiskSize;
            while (rem > 0) {
                DWORD toRead = (rem > CHUNK) ? CHUNK : (DWORD)rem;
                DWORD bytesRead = 0;
                ReadFile(hTemp, buf, toRead, &bytesRead, NULL);
                WriteFile(hOut, buf, bytesRead, &wr, NULL);
                rem -= bytesRead;
            }
            free(buf);
        } else if (middleBuf) {
            /* In-place: write from pre-read buffer */
            WriteFile(hOut, middleBuf, (DWORD)middleSize, &wr, NULL);
            free(middleBuf);
            middleBuf = NULL;
        } else {
            /* Stream raw middle from input file (copy mode) */
            HANDLE hIn2 = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                                      OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hIn2 != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER seekPos;
                seekPos.QuadPart = (LONGLONG)headSize;
                SetFilePointerEx(hIn2, seekPos, NULL, FILE_BEGIN);
                const DWORD CHUNK = 64 * 1024;
                u8 *buf = (u8 *)malloc(CHUNK);
                u64 rem = middleSize;
                while (rem > 0) {
                    DWORD toRead = (rem > CHUNK) ? CHUNK : (DWORD)rem;
                    DWORD bytesRead = 0;
                    ReadFile(hIn2, buf, toRead, &bytesRead, NULL);
                    WriteFile(hOut, buf, bytesRead, &wr, NULL);
                    rem -= bytesRead;
                }
                free(buf);
                CloseHandle(hIn2);
            }
        }
    }

    /* Write encrypted tail */
    if (doTail && encTail) {
        WriteFile(hOut, tailNonce, 12, &wr, NULL);
        WriteFile(hOut, tailTag, 16, &wr, NULL);
        WriteFile(hOut, encTail, tailDiskSize, &wr, NULL);
    }

    CloseHandle(hOut);
    free(encHead);
    free(encMeta);
    if (encTail) free(encTail);
    if (middleBuf) free(middleBuf);
    if (hTemp != INVALID_HANDLE_VALUE) CloseHandle(hTemp);

    /* Body obfuscation (in-place only, after file is written) */
    if (doBodyObfuscate) {
        /* Reopen file for in-place XOR of the middle region */
        HANDLE hRw = CreateFileW(useInplace ? inputPath : outPath, GENERIC_READ | GENERIC_WRITE,
                                 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hRw != INVALID_HANDLE_VALUE) {
            /* Compute body start: after header+encHead */
            u64 bodyStart = 4 + 1 + 16 + 12 + 16 + 4 + metaLen + 12 + 16 + headDiskSize;
            u64 bodyLen = middleSize; /* raw or compressed */

            kwarp_aes_ctr_xor_file(key, preBodyNonce, hRw, bodyStart, bodyLen, NULL);
            CloseHandle(hRw);
        }
    }

    SecureZeroMemory(key, 32);
    SecureZeroMemory(metaKey, 32);

    if (useInplace) {
        MoveFileW(inputPath, outPath);
        LogMsg(L"  OK (in-place): %s -> %s", fname, outName);
    } else {
        LogMsg(L"  OK: %s -> %s", fname, outName);
    }

    if (outNameBuf && outNameBufSize > 0) {
        wcsncpy(outNameBuf, outName, outNameBufSize - 1);
        outNameBuf[outNameBufSize - 1] = L'\0';
    }

    return true;
}

/* -- KvhWarp v2 Decrypt -------------------------------------- */

bool kwarp_unwarp_file(const wchar_t *inputPath, const wchar_t *outputDir, const char *password) {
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

    /* Verify magic */
    bool isInplace = false;
    bool isFooterFormat = false; /* Python-style in-place: footer at end */
    if (fsize < 53) {
        LogMsg(L"  ERROR: File too small");
        free(fileData);
        return false;
    }
    if (memcmp(fileData, KWARP_MAGIC_COPY_V2, 4) == 0) {
        isInplace = false;
    } else if (memcmp(fileData, KWARP_MAGIC_INPLACE_V2, 4) == 0) {
        isInplace = true;
    } else if (memcmp(fileData + fsize - 4, KWARP_MAGIC_INPLACE_V2, 4) == 0) {
        isInplace = true;
        isFooterFormat = true;
    } else {
        LogMsg(L"  ERROR: Not a KWR2/KWI2 file");
        free(fileData);
        return false;
    }

    /* Parse header or footer */
    size_t pos = 0;
    u8 kdfType;
    u8 salt[16];
    u8 metaNonce[12];
    u8 metaTag[16];
    u32 metaLen;

    if (isFooterFormat) {
        /* Python in-place: footer at end, read backwards
         * Layout (from end): magic(4) | kdf(1) | salt(16) | meta_nonce(12) | meta_tag(16) | meta_len(4) | enc_meta(N)
         */
        size_t end = (size_t)fsize;
        /* magic already verified at end-4 */
        kdfType = fileData[end - 5];
        memcpy(salt, fileData + end - 21, 16);
        memcpy(metaNonce, fileData + end - 33, 12);
        memcpy(metaTag, fileData + end - 49, 16);
        metaLen = kwarp_read_u32_le(fileData + end - 53);
        if (metaLen > end - 53) {
            LogMsg(L"  ERROR: Corrupt file (metadata overflow)");
            free(fileData);
            return false;
        }
        pos = end - 53 - metaLen; /* points to start of enc_meta */
    } else {
        /* Header format (C++ native or copy mode) */
        pos = 4;
        kdfType = fileData[pos++];
        memcpy(salt, fileData + pos, 16); pos += 16;
        memcpy(metaNonce, fileData + pos, 12); pos += 12;
        memcpy(metaTag, fileData + pos, 16); pos += 16;
        metaLen = kwarp_read_u32_le(fileData + pos); pos += 4;

        if (pos + metaLen > fsize) {
            LogMsg(L"  ERROR: Corrupt file (metadata overflow)");
            free(fileData);
            return false;
        }
    }

    /* Derive key (initial -- may be re-derived if enhanced) */
    u8 key[32];
    if (kdfType == KWARP_KDF_SCRYPT) {
        kwarp_derive_key_scrypt(password, strlen(password), salt, 16, key);
    } else {
        kwarp_derive_key_sha256(password, salt, 16, key);
    }

    /* Decrypt metadata */
    u8 *metaPlain = (u8 *)malloc(metaLen + 1);
    if (!kwarp_aes_gcm_decrypt(key, 32, metaNonce, 12, fileData + pos, metaLen, metaTag, metaPlain)) {
        LogMsg(L"  ERROR: Wrong password or corrupt metadata");
        free(fileData); free(metaPlain);
        SecureZeroMemory(key, 32);
        return false;
    }
    metaPlain[metaLen] = '\0';
    pos += metaLen;

    /* Parse metadata JSON */
    char *metaStr = (char *)metaPlain;
    char origName[MAX_PATH] = { 0 };
    u64 origSize = 0;
    u32 encryptSize = KWARP_DEFAULT_ENCRYPT_SIZE;

    _json_get_str(metaStr, "orig_name", origName, MAX_PATH);
    origSize = (u64)_json_get_int(metaStr, "orig_size", 0);
    encryptSize = (u32)_json_get_int(metaStr, "encrypt_size", KWARP_DEFAULT_ENCRYPT_SIZE);

    /* Enhanced password recovery */
    bool enhanced = _json_get_bool(metaStr, "enhanced", false);
    if (enhanced) {
        /* Recover auto-password from encrypted_auto_password field */
        char encApHex[512] = { 0 };
        _json_get_str(metaStr, "encrypted_auto_password", encApHex, sizeof(encApHex));
        size_t apBlobLen = strlen(encApHex) / 2;
        if (apBlobLen > 28) {
            u8 *apBlob = (u8 *)malloc(apBlobLen);
            size_t actualBlobLen = 0;
            kwarp_hex_to_bytes(encApHex, apBlob, apBlobLen, &actualBlobLen);
            /* Derive auto-password decryption key */
            u8 autoSaltBuf[32];
            {
                u8 tmp[48];
                memcpy(tmp, salt, 16);
                memcpy(tmp + 16, "auto_password_salt", 18);
                kwarp_sha256(tmp, 34, autoSaltBuf);
            }
            u8 autoKey[32];
            if (kdfType == KWARP_KDF_SCRYPT) {
                kwarp_derive_key_scrypt(password, strlen(password), autoSaltBuf, 16, autoKey);
            } else {
                kwarp_derive_key_sha256(password, autoSaltBuf, 16, autoKey);
            }
            /* Decrypt: nonce(12) + tag(16) + ciphertext */
            u8 apNonce[12], apTag[16];
            memcpy(apNonce, apBlob, 12);
            memcpy(apTag, apBlob + 12, 16);
            size_t apLen = apBlobLen - 28;
            u8 *apPlain = (u8 *)malloc(apLen + 1);
            if (kwarp_aes_gcm_decrypt(autoKey, 32, apNonce, 12, apBlob + 28, apLen, apTag, apPlain)) {
                apPlain[apLen] = '\0';
                /* Derive hybrid password and re-derive key */
                std::string hybridPw;
                if (password && password[0]) {
                    hybridPw = kwarp_generate_hybrid_password(password, (const char *)apPlain);
                } else {
                    hybridPw = std::string((const char *)apPlain, apLen);
                }
                /* Re-derive encryption key from hybrid */
                if (kdfType == KWARP_KDF_SCRYPT) {
                    kwarp_derive_key_scrypt(hybridPw.c_str(), hybridPw.size(), salt, 16, key);
                } else {
                    kwarp_derive_key_sha256(hybridPw.c_str(), salt, 16, key);
                }
            }
            SecureZeroMemory(autoKey, 32);
            free(apPlain);
            free(apBlob);
        }
    }

    /* Parse compression/tail fields */
    bool doTail = _json_get_bool(metaStr, "encrypt_tail", false);
    u32 headDiskSize = (u32)_json_get_int(metaStr, "head_disk_size", 0);
    char headAlgo[32] = { 0 };
    _json_get_str(metaStr, "head_algo", headAlgo, sizeof(headAlgo));
    u32 tailDiskSize = (u32)_json_get_int(metaStr, "tail_disk_size", 0);
    char tailAlgo[32] = { 0 };
    _json_get_str(metaStr, "tail_algo", tailAlgo, sizeof(tailAlgo));
    u64 middleDiskSize = (u64)_json_get_int(metaStr, "middle_disk_size", 0);
    u64 middleOrigSize = (u64)_json_get_int(metaStr, "middle_orig_size", 0);
    char middleAlgo[32] = { 0 };
    _json_get_str(metaStr, "middle_algo", middleAlgo, sizeof(middleAlgo));

    /* Determine actual head disk size (for backward compat) */
    u32 actualHeadDisk = (headAlgo[0] && headDiskSize > 0) ? headDiskSize : encryptSize;

    /* Body obfuscation fields (Python in-place) */
    bool bodyObfuscated = _json_get_bool(metaStr, "body_obfuscated", false);
    char bodyNonceHex[32] = { 0 };
    _json_get_str(metaStr, "body_nonce", bodyNonceHex, sizeof(bodyNonceHex));

    /* Footer-format specific: head_nonce/head_tag in metadata */
    char headNonceHex[32] = { 0 };
    char headTagHex[48] = { 0 };
    char tailNonceHex[32] = { 0 };
    char tailTagHex[48] = { 0 };
    if (isFooterFormat) {
        _json_get_str(metaStr, "head_nonce", headNonceHex, sizeof(headNonceHex));
        _json_get_str(metaStr, "head_tag", headTagHex, sizeof(headTagHex));
        if (doTail) {
            _json_get_str(metaStr, "tail_nonce", tailNonceHex, sizeof(tailNonceHex));
            _json_get_str(metaStr, "tail_tag", tailTagHex, sizeof(tailTagHex));
        }
    }

    free(metaPlain);

    /* === Footer-format in-place: dedicated path === */
    if (isFooterFormat) {
        /* Head ciphertext is at file offset 0, size = encryptSize (or orig_size if smaller) */
        u32 headSize = (origSize < encryptSize) ? (u32)origSize : encryptSize;
        u8 headNonceF[12], headTagF[16];
        kwarp_hex_to_bytes(headNonceHex, headNonceF, 12, NULL);
        kwarp_hex_to_bytes(headTagHex, headTagF, 16, NULL);

        u8 *decHeadF = (u8 *)malloc(headSize);
        if (!kwarp_aes_gcm_decrypt(key, 32, headNonceF, 12, fileData, headSize, headTagF, decHeadF)) {
            LogMsg(L"  ERROR: Head decryption failed (wrong password?)");
            free(fileData); free(decHeadF);
            SecureZeroMemory(key, 32);
            return false;
        }

        /* Tail decryption */
        u8 *decTailF = NULL;
        u32 tailSize = encryptSize;
        if (doTail && origSize >= 2 * (u64)encryptSize) {
            u8 tailNonceF[12], tailTagF[16];
            kwarp_hex_to_bytes(tailNonceHex, tailNonceF, 12, NULL);
            kwarp_hex_to_bytes(tailTagHex, tailTagF, 16, NULL);
            size_t tailOff = (size_t)(origSize - encryptSize);
            decTailF = (u8 *)malloc(tailSize);
            if (!kwarp_aes_gcm_decrypt(key, 32, tailNonceF, 12, fileData + tailOff, tailSize, tailTagF, decTailF)) {
                LogMsg(L"  WARNING: Tail decryption failed");
                free(decTailF);
                decTailF = NULL;
            }
        }

        /* Body un-obfuscation (XOR with AES-CTR keystream) */
        u64 bodyStart = headSize;
        u64 bodyEnd = doTail ? (origSize - encryptSize) : origSize;
        u64 bodyLen = (bodyEnd > bodyStart) ? (bodyEnd - bodyStart) : 0;
        u8 *middleData = NULL;
        if (bodyLen > 0) {
            middleData = (u8 *)malloc((size_t)bodyLen);
            memcpy(middleData, fileData + bodyStart, (size_t)bodyLen);
            if (bodyObfuscated && bodyNonceHex[0]) {
                u8 bodyNonceF[8];
                kwarp_hex_to_bytes(bodyNonceHex, bodyNonceF, 8, NULL);
                kwarp_aes_ctr_xor(key, bodyNonceF, middleData, (size_t)bodyLen);
            }
        }

        /* Write output: overwrite original file with decrypted content */
        std::wstring outFnF = origName[0] ? kwarp_utf8_to_wide(origName) : L"decrypted.bin";
        wchar_t outPathF[MAX_PATH];
        {
            wchar_t dir[MAX_PATH];
            wcscpy(dir, inputPath);
            wchar_t *sl = wcsrchr(dir, L'\\');
            if (sl) *sl = L'\0';
            swprintf(outPathF, MAX_PATH, L"%s\\%s", dir, outFnF.c_str());
        }
        HANDLE hOutF = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL,
                                   TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hOutF == INVALID_HANDLE_VALUE) {
            LogMsg(L"  ERROR: Cannot create output file");
            free(fileData); free(decHeadF); if (middleData) free(middleData); if (decTailF) free(decTailF);
            SecureZeroMemory(key, 32);
            return false;
        }
        DWORD wrF;
        WriteFile(hOutF, decHeadF, headSize, &wrF, NULL);
        if (middleData) {
            WriteFile(hOutF, middleData, (DWORD)bodyLen, &wrF, NULL);
            free(middleData);
        }
        if (decTailF) {
            WriteFile(hOutF, decTailF, tailSize, &wrF, NULL);
            free(decTailF);
        }
        CloseHandle(hOutF);
        free(decHeadF);

        /* Rename back to original name */
        if (origName[0] && _wcsicmp(inputPath, outPathF) != 0) {
            if (MoveFileW(inputPath, outPathF)) {
                LogMsg(L"  Restored: %s", outPathF);
            }
        }

        free(fileData);
        SecureZeroMemory(key, 32);
        return true;
    }

    /* Read head crypto (header-format: nonce + tag + ciphertext inline) */
    if (pos + 12 + 16 + actualHeadDisk > fsize) {
        LogMsg(L"  ERROR: Corrupt file (head overflow)");
        free(fileData);
        SecureZeroMemory(key, 32);
        return false;
    }

    u8 headNonce[12];
    memcpy(headNonce, fileData + pos, 12); pos += 12;
    u8 headTag[16];
    memcpy(headTag, fileData + pos, 16); pos += 16;

    u8 *decHead = (u8 *)malloc(actualHeadDisk);
    if (!kwarp_aes_gcm_decrypt(key, 32, headNonce, 12, fileData + pos, actualHeadDisk, headTag, decHead)) {
        LogMsg(L"  ERROR: Head decryption failed (wrong password?)");
        free(fileData); free(decHead);
        SecureZeroMemory(key, 32);
        return false;
    }
    pos += actualHeadDisk;

    /* Decompress head if needed */
    u8 *headPlain = decHead;
    u32 headPlainSize = actualHeadDisk;
    if (headAlgo[0]) {
        size_t decompLen = encryptSize;
        u8 *decompBuf = (u8 *)malloc(decompLen);
        if (kwarp_zlib_decompress(decHead, actualHeadDisk, decompBuf, decompLen, &decompLen)) {
            headPlain = decompBuf;
            headPlainSize = (u32)decompLen;
            free(decHead);
        } else {
            free(decompBuf);
            /* Decompression failed -- use raw */
        }
    }

    /* Output file */
    std::wstring outFn = origName[0] ? kwarp_utf8_to_wide(origName) : L"decrypted.bin";
    wchar_t outPath[MAX_PATH];
    if (isInplace) {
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
        hOut = CreateFileW(inputPath, GENERIC_WRITE, 0, NULL, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    } else {
        hOut = CreateFileW(outPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hOut == INVALID_HANDLE_VALUE) {
        LogMsg(L"  ERROR: Cannot create output file");
        free(fileData); free(headPlain);
        SecureZeroMemory(key, 32);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, headPlain, headPlainSize, &wr, NULL);
    free(headPlain);

    /* Middle region */
    if (doTail) {
        /* Middle size is everything between head and tail crypto */
        u64 actualMiddle = (middleAlgo[0] && middleDiskSize > 0) ? middleDiskSize : middleOrigSize;
        if (actualMiddle == 0) {
            /* Legacy: calculate from file structure */
            u64 tailStructSize = 12 + 16 + (tailDiskSize > 0 ? tailDiskSize : encryptSize);
            if (pos + tailStructSize <= fsize) {
                actualMiddle = fsize - pos - tailStructSize;
            }
        }

        if (middleAlgo[0] && actualMiddle > 0) {
            /* Un-XOR first (on-disk data), then decompress */
            if (bodyObfuscated && bodyNonceHex[0]) {
                u8 bNonce[8]; kwarp_hex_to_bytes(bodyNonceHex, bNonce, 8, NULL);
                kwarp_aes_ctr_xor(key, bNonce, fileData + pos, (size_t)actualMiddle);
            }
            /* Decompress middle */
            size_t decompLen = (size_t)middleOrigSize;
            u8 *decompBuf = (u8 *)malloc(decompLen);
            if (kwarp_zlib_decompress(fileData + pos, (size_t)actualMiddle, decompBuf, decompLen, &decompLen)) {
                WriteFile(hOut, decompBuf, (DWORD)decompLen, &wr, NULL);
            } else {
                /* Fallback: write raw */
                WriteFile(hOut, fileData + pos, (DWORD)actualMiddle, &wr, NULL);
            }
            free(decompBuf);
            pos += (size_t)actualMiddle;
        } else if (actualMiddle > 0) {
            if (bodyObfuscated && bodyNonceHex[0]) {
                u8 bNonce[8]; kwarp_hex_to_bytes(bodyNonceHex, bNonce, 8, NULL);
                kwarp_aes_ctr_xor(key, bNonce, fileData + pos, (size_t)actualMiddle);
            }
            WriteFile(hOut, fileData + pos, (DWORD)actualMiddle, &wr, NULL);
            pos += (size_t)actualMiddle;
        }

        /* Decrypt tail */
        u32 actualTailDisk = (tailAlgo[0] && tailDiskSize > 0) ? tailDiskSize : encryptSize;
        if (pos + 12 + 16 + actualTailDisk <= fsize) {
            u8 tailNonce[12], tailTag[16];
            memcpy(tailNonce, fileData + pos, 12); pos += 12;
            memcpy(tailTag, fileData + pos, 16); pos += 16;
            u8 *decTail = (u8 *)malloc(actualTailDisk);
            if (kwarp_aes_gcm_decrypt(key, 32, tailNonce, 12, fileData + pos, actualTailDisk, tailTag, decTail)) {
                /* Decompress tail if needed */
                if (tailAlgo[0]) {
                    size_t tailDecompLen = encryptSize;
                    u8 *tailDecomp = (u8 *)malloc(tailDecompLen);
                    if (kwarp_zlib_decompress(decTail, actualTailDisk, tailDecomp, tailDecompLen, &tailDecompLen)) {
                        WriteFile(hOut, tailDecomp, (DWORD)tailDecompLen, &wr, NULL);
                    } else {
                        WriteFile(hOut, decTail, actualTailDisk, &wr, NULL);
                    }
                    free(tailDecomp);
                } else {
                    WriteFile(hOut, decTail, actualTailDisk, &wr, NULL);
                }
            } else {
                LogMsg(L"  WARNING: Tail decryption failed");
            }
            free(decTail);
            pos += actualTailDisk;
        }
    } else {
        /* No tail encryption -- middle is plain remainder */
        u64 remaining = fsize - pos;
        if (remaining > 0) {
            /* Un-XOR body first (operates on the on-disk ciphertext) */
            if (bodyObfuscated && bodyNonceHex[0]) {
                u8 bNonce[8]; kwarp_hex_to_bytes(bodyNonceHex, bNonce, 8, NULL);
                kwarp_aes_ctr_xor(key, bNonce, fileData + pos, (size_t)remaining);
            }
            if (middleAlgo[0] && middleDiskSize > 0) {
                /* Compressed middle without tail */
                size_t decompLen = (size_t)middleOrigSize;
                u8 *decompBuf = (u8 *)malloc(decompLen);
                if (kwarp_zlib_decompress(fileData + pos, (size_t)middleDiskSize, decompBuf, decompLen, &decompLen)) {
                    WriteFile(hOut, decompBuf, (DWORD)decompLen, &wr, NULL);
                } else {
                    WriteFile(hOut, fileData + pos, (DWORD)remaining, &wr, NULL);
                }
                free(decompBuf);
            } else {
                WriteFile(hOut, fileData + pos, (DWORD)remaining, &wr, NULL);
            }
        }
    }

    CloseHandle(hOut);

    if (isInplace) {
        MoveFileW(inputPath, outPath);
    }

    free(fileData);
    SecureZeroMemory(key, 32);

    LogMsg(L"  OK: decrypted -> %s", outFn.c_str());
    return true;
}

/* -- ESLock Decrypt ------------------------------------------ */

bool kwarp_unlock_eslock(const wchar_t *inputPath, const wchar_t *outputDir,
                         const char *password, bool inplace) {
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

    /* Read footer_length (last 4 bytes, big-endian) */
    u32 footerLen = kwarp_read_u32_be(fileData + fsize - 4);

    if (footerLen < 30 || footerLen > 1024 || (u64)footerLen > fsize) {
        LogMsg(L"  ERROR: Invalid ESLock footer length (%u)", footerLen);
        free(fileData);
        return false;
    }

    u8 *footer = fileData + fsize - footerLen;
    size_t dataLen = (size_t)(fsize - footerLen);

    /* Validate CRC32 */
    u32 storedCrc = kwarp_read_u32_be(footer + footerLen - 8);
    u32 calcCrc = kwarp_crc32(footer, footerLen - 12);
    if (storedCrc != calcCrc) {
        LogMsg(L"  WARNING: CRC mismatch (stored=%08X calc=%08X), trying anyway...", storedCrc, calcCrc);
    }

    /* Key at footer[-29:-13] */
    u8 embeddedKey[16];
    memcpy(embeddedKey, footer + footerLen - 29, 16);

    /* Parse footer header */
    size_t fpos = 0;
    u8 flag = footer[fpos++];
    bool fullEncrypt = (flag == 0xFF);
    u32 blockSize = 0;

    if (!fullEncrypt) {
        if (fpos + 4 > footerLen) { LogMsg(L"  ERROR: Footer parse error"); free(fileData); return false; }
        blockSize = kwarp_read_u32_be(footer + fpos); fpos += 4;
    }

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

    /* Build AES-128 key */
    u8 aesKey[16];
    if (password && password[0]) {
        kwarp_md5((u8 *)password, strlen(password), aesKey);
    } else {
        memcpy(aesKey, embeddedKey, 16);
    }

    /* Decrypt original filename */
    std::string origFilename;
    if (encNameData && encNameLen > 0) {
        size_t padLen = ((encNameLen - 1) / 16 + 1) * 16;
        u8 *padBuf = (u8 *)calloc(padLen, 1);
        memcpy(padBuf, encNameData, encNameLen);
        u8 *decName = (u8 *)malloc(padLen);
        u8 nameIv[16];
        kwarp_eslock_iv(nameIv);
        if (kwarp_aes_cfb_decrypt(aesKey, 16, nameIv, padBuf, padLen, decName)) {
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
        u8 iv[16];
        kwarp_eslock_iv(iv);
        if (!kwarp_aes_cfb_decrypt(aesKey, 16, iv, fileData, dataLen, decData)) {
            LogMsg(L"  ERROR: AES-CFB decryption failed");
            free(fileData); free(decData);
            return false;
        }
    } else {
        if (blockSize == 0 || (size_t)blockSize * 2 > dataLen) {
            u8 iv[16];
            kwarp_eslock_iv(iv);
            kwarp_aes_cfb_decrypt(aesKey, 16, iv, fileData, dataLen, decData);
        } else {
            u8 headIv[16];
            kwarp_eslock_iv(headIv);
            kwarp_aes_cfb_decrypt(aesKey, 16, headIv, fileData, blockSize, decData);

            size_t middleLen = dataLen - 2 * (size_t)blockSize;
            if (middleLen > 0) {
                memcpy(decData + blockSize, fileData + blockSize, middleLen);
            }

            size_t tailStart = dataLen - blockSize;
            u8 tailIv[16];
            kwarp_eslock_iv(tailIv);
            kwarp_aes_cfb_decrypt(aesKey, 16, tailIv, fileData + tailStart, blockSize, decData + tailStart);
        }
    }

    /* Determine output filename */
    std::wstring outName;
    if (!origFilename.empty()) {
        outName = kwarp_utf8_to_wide(origFilename.c_str());
    } else {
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

    if (inplace) {
        MoveFileW(inputPath, outPath);
    }

    LogMsg(L"  OK: %s -> %s", wcsrchr(inputPath, L'\\') + 1, outName.c_str());
    return true;
}

/* -- ESLock Encrypt ------------------------------------------ */

bool kwarp_lock_eslock(const wchar_t *inputPath, const wchar_t *outputDir,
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
    if (fsize > KWARP_MAX_FILE_SIZE) {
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
        kwarp_md5((u8 *)password, strlen(password), aesKey);
    } else {
        kwarp_random(aesKey, 16);
    }

    u8 iv[16];
    kwarp_eslock_iv(iv);

    bool fullMode = (fsize < (u64)blockSize * 2);
    u8 flag = fullMode ? 0xFF : 0x04;

    /* Encrypt file data */
    u8 *encData = (u8 *)malloc((size_t)fsize);

    if (fullMode) {
        u8 encIv[16]; kwarp_eslock_iv(encIv);
        kwarp_aes_cfb_encrypt(aesKey, 16, encIv, fileData, (size_t)fsize, encData);
    } else {
        u8 headIv[16]; kwarp_eslock_iv(headIv);
        kwarp_aes_cfb_encrypt(aesKey, 16, headIv, fileData, blockSize, encData);

        size_t middleLen = (size_t)fsize - 2 * blockSize;
        if (middleLen > 0) {
            memcpy(encData + blockSize, fileData + blockSize, middleLen);
        }

        size_t tailStart = (size_t)fsize - blockSize;
        u8 tailIv[16]; kwarp_eslock_iv(tailIv);
        kwarp_aes_cfb_encrypt(aesKey, 16, tailIv, fileData + tailStart, blockSize, encData + tailStart);
    }

    /* Get original filename */
    const wchar_t *fname = wcsrchr(inputPath, L'\\');
    fname = fname ? fname + 1 : inputPath;
    std::string nameUtf8 = kwarp_wide_to_utf8(fname);

    /* Encrypt filename */
    size_t nameLen = nameUtf8.size();
    u8 *encName = NULL;
    u8 nameLenByte = 0xFF;
    if (nameLen > 0 && nameLen <= 254) {
        nameLenByte = (u8)nameLen;
        size_t padLen = ((nameLen - 1) / 16 + 1) * 16;
        u8 *padBuf = (u8 *)calloc(padLen, 1);
        memcpy(padBuf, nameUtf8.c_str(), nameLen);
        u8 *encBuf = (u8 *)malloc(padLen);
        u8 nameIv[16]; kwarp_eslock_iv(nameIv);
        kwarp_aes_cfb_encrypt(aesKey, 16, nameIv, padBuf, padLen, encBuf);
        encName = (u8 *)malloc(nameLen);
        memcpy(encName, encBuf, nameLen);
        free(padBuf);
        free(encBuf);
    }

    /* Build footer */
    u8 footer[512];
    size_t fpos = 0;

    footer[fpos++] = flag;
    if (!fullMode) {
        kwarp_write_u32_be(footer + fpos, blockSize); fpos += 4;
    }
    footer[fpos++] = nameLenByte;
    if (nameLenByte != 0xFF && encName) {
        memcpy(footer + fpos, encName, nameLen); fpos += nameLen;
    }
    footer[fpos++] = 0x10;
    memcpy(footer + fpos, aesKey, 16); fpos += 16;
    footer[fpos++] = 0x00;

    u32 crc = kwarp_crc32(footer, fpos);

    memset(footer + fpos, 0, 4); fpos += 4;
    kwarp_write_u32_be(footer + fpos, crc); fpos += 4;
    u32 footerTotalLen = (u32)(fpos + 4);
    kwarp_write_u32_be(footer + fpos, footerTotalLen); fpos += 4;

    /* Output path: timestamp-based filename */
    wchar_t outPath[MAX_PATH];
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t tsName[32];
    swprintf(tsName, 32, L"%04d%02d%02d%02d%02d%02d%03d",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);

    if (inplace) {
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

    /* Write output */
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

    if (inplace) {
        MoveFileW(inputPath, outPath);
    }

    const wchar_t *outFn = wcsrchr(outPath, L'\\');
    outFn = outFn ? outFn + 1 : outPath;
    LogMsg(L"  OK: %s -> %s", fname, outFn);
    SecureZeroMemory(aesKey, 16);
    return true;
}

/* -- Generate unique timestamp name -------------------------- */

std::wstring kwarp_generate_timestamp_name(const wchar_t *dir, const wchar_t *ext) {
    for (int attempt = 0; attempt < 100; attempt++) {
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        u64 ns = ((u64)ft.dwHighDateTime << 32 | ft.dwLowDateTime) * 100;

        wchar_t name[MAX_PATH];
        if (ext && ext[0])
            swprintf(name, MAX_PATH, L"%llu%s", ns, ext);
        else
            swprintf(name, MAX_PATH, L"%llu", ns);

        wchar_t fullPath[MAX_PATH];
        swprintf(fullPath, MAX_PATH, L"%s\\%s", dir, name);
        if (GetFileAttributesW(fullPath) == INVALID_FILE_ATTRIBUTES)
            return std::wstring(name);

        Sleep(1);
    }
    /* Fallback: append random suffix */
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    u64 ns = ((u64)ft.dwHighDateTime << 32 | ft.dwLowDateTime) * 100;
    u8 rnd[2];
    kwarp_random(rnd, 2);
    u32 suffix = ((u32)rnd[0] << 8) | rnd[1];

    wchar_t name[MAX_PATH];
    if (ext && ext[0])
        swprintf(name, MAX_PATH, L"%llu_%u%s", ns, suffix, ext);
    else
        swprintf(name, MAX_PATH, L"%llu_%u", ns, suffix);
    return std::wstring(name);
}

/* -- Warp arbitrary buffer into .ks container ---------------- */

bool kwarp_warp_buffer(const u8 *data, size_t dataLen, const wchar_t *outputPath,
                       const char *password, int kdf, const char *origName) {
    /* Generate salt -- match Python convention */
    u8 salt[16];
    if (kdf == KWARP_KDF_SCRYPT) {
        kwarp_random(salt, 16);
    } else {
        memset(salt, 0, 16);
    }

    /* Derive key */
    u8 key[32];
    if (kdf == KWARP_KDF_SCRYPT) {
        if (!kwarp_derive_key_scrypt(password, strlen(password), salt, 16, key))
            return false;
    } else {
        if (!kwarp_derive_key_sha256(password, salt, 16, key))
            return false;
    }

    /* Encrypt full data as head */
    u8 nonce[12];
    kwarp_random(nonce, 12);
    u8 tag[16];
    u8 *encData = (u8 *)malloc(dataLen);
    if (!encData) return false;
    if (!kwarp_aes_gcm_encrypt(key, 32, nonce, 12, data, dataLen, encData, tag)) {
        free(encData);
        return false;
    }

    /* Build metadata JSON */
    char metaJson[512];
    sprintf(metaJson,
        "{\"orig_name\":\"%s\",\"orig_size\":%llu,\"kdf\":%d,"
        "\"salt\":\"%s\",\"encrypt_size\":%llu}",
        origName, (unsigned long long)dataLen, kdf,
        kwarp_bytes_to_hex(salt, 16).c_str(), (unsigned long long)dataLen);

    /* Encrypt metadata */
    u8 metaNonce[12];
    kwarp_random(metaNonce, 12);
    u8 metaTag[16];
    size_t metaLen = strlen(metaJson);
    u8 *encMeta = (u8 *)malloc(metaLen);
    kwarp_aes_gcm_encrypt(key, 32, metaNonce, 12, (u8 *)metaJson, metaLen, encMeta, metaTag);

    /* Write output */
    HANDLE hOut = CreateFileW(outputPath, GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) {
        free(encData); free(encMeta);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, KWARP_MAGIC_COPY_V2, 4, &wr, NULL);
    u8 kdfByte = (u8)kdf;
    WriteFile(hOut, &kdfByte, 1, &wr, NULL);
    WriteFile(hOut, salt, 16, &wr, NULL);
    WriteFile(hOut, metaNonce, 12, &wr, NULL);
    WriteFile(hOut, metaTag, 16, &wr, NULL);
    u8 metaLenBytes[4];
    kwarp_write_u32_le(metaLenBytes, (u32)metaLen);
    WriteFile(hOut, metaLenBytes, 4, &wr, NULL);
    WriteFile(hOut, encMeta, (DWORD)metaLen, &wr, NULL);
    WriteFile(hOut, nonce, 12, &wr, NULL);
    WriteFile(hOut, tag, 16, &wr, NULL);
    WriteFile(hOut, encData, (DWORD)dataLen, &wr, NULL);

    CloseHandle(hOut);
    free(encData);
    free(encMeta);
    SecureZeroMemory(key, 32);
    return true;
}

/* -- Unwarp .ks to memory buffer ----------------------------- */

bool kwarp_unwarp_to_buffer(const wchar_t *inputPath, const char *password,
                            u8 **outBuf, size_t *outLen) {
    HANDLE hf = CreateFileW(inputPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    u64 fsize = fileSize.QuadPart;

    u8 *fileData = (u8 *)malloc((size_t)fsize);
    DWORD rd;
    ReadFile(hf, fileData, (DWORD)fsize, &rd, NULL);
    CloseHandle(hf);

    if (fsize < 53 || (memcmp(fileData, KWARP_MAGIC_COPY_V2, 4) != 0 &&
                       memcmp(fileData, KWARP_MAGIC_INPLACE_V2, 4) != 0)) {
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
    u32 metaLen = kwarp_read_u32_le(fileData + pos); pos += 4;

    if (pos + metaLen > fsize) { free(fileData); return false; }

    /* Derive key */
    u8 key[32];
    if (kdfType == KWARP_KDF_SCRYPT)
        kwarp_derive_key_scrypt(password, strlen(password), salt, 16, key);
    else
        kwarp_derive_key_sha256(password, salt, 16, key);

    /* Decrypt metadata to get encrypt_size */
    u8 *metaPlain = (u8 *)malloc(metaLen + 1);
    if (!kwarp_aes_gcm_decrypt(key, 32, metaNonce, 12, fileData + pos, metaLen, metaTag, metaPlain)) {
        free(fileData); free(metaPlain);
        SecureZeroMemory(key, 32);
        return false;
    }
    metaPlain[metaLen] = '\0';
    pos += metaLen;

    /* Parse encrypt_size from metadata */
    u32 encryptSize = KWARP_DEFAULT_ENCRYPT_SIZE;
    char *p = strstr((char *)metaPlain, "\"encrypt_size\":");
    if (p) encryptSize = (u32)strtoul(p + 15, NULL, 10);

    u64 origSize = 0;
    p = strstr((char *)metaPlain, "\"orig_size\":");
    if (p) origSize = strtoull(p + 12, NULL, 10);

    free(metaPlain);

    /* Read head crypto */
    if (pos + 12 + 16 + encryptSize > fsize) {
        free(fileData); SecureZeroMemory(key, 32);
        return false;
    }

    u8 headNonce[12];
    memcpy(headNonce, fileData + pos, 12); pos += 12;
    u8 headTag[16];
    memcpy(headTag, fileData + pos, 16); pos += 16;

    u8 *decHead = (u8 *)malloc(encryptSize);
    if (!kwarp_aes_gcm_decrypt(key, 32, headNonce, 12, fileData + pos, encryptSize, headTag, decHead)) {
        free(fileData); free(decHead);
        SecureZeroMemory(key, 32);
        return false;
    }
    pos += encryptSize;

    /* Reassemble: decrypted head + plaintext tail */
    u64 remaining = fsize - pos;
    size_t totalSize = (size_t)(encryptSize + remaining);
    u8 *result = (u8 *)malloc(totalSize);
    memcpy(result, decHead, encryptSize);
    if (remaining > 0)
        memcpy(result + encryptSize, fileData + pos, (size_t)remaining);

    free(fileData);
    free(decHead);
    SecureZeroMemory(key, 32);

    *outBuf = result;
    *outLen = totalSize;
    return true;
}
