/*
 * kwarp_compress.cpp - zlib compression wrappers and should-compress logic
 */

#include "../include/kwarp.h"
#include <zlib.h>
#include <string.h>

#pragma comment(lib, "zs.lib")

/* -- Extension lists for COMPRESS_AUTO ----------------------- */

static const wchar_t *_always_compress_exts[] = {
    L".txt", L".log", L".md", L".csv", L".json", L".xml", L".html", L".htm",
    L".ini", L".cfg", L".yml", L".yaml", L".c", L".h", L".cpp", L".hpp",
    L".py", L".js", L".ts", L".css", L".sql", L".bat", L".sh", L".ps1",
    L".rtf", L".tex", NULL
};

static const wchar_t *_never_compress_exts[] = {
    /* Video */
    L".mp4", L".mkv", L".mov", L".avi", L".wmv", L".flv", L".webm", L".m4v",
    L".mpg", L".mpeg", L".3gp", L".ts",
    /* Audio */
    L".mp3", L".aac", L".ogg", L".oga", L".opus", L".m4a", L".wma", L".flac",
    /* Images */
    L".jpg", L".jpeg", L".png", L".gif", L".webp", L".heic", L".heif",
    L".tif", L".tiff", L".bmp",
    /* Archives */
    L".zip", L".rar", L".7z", L".gz", L".bz2", L".xz", L".lz", L".lzma",
    L".zst", L".cab", L".arj",
    /* Office (zip-based) */
    L".docx", L".xlsx", L".pptx", L".odt", L".ods", L".odp", L".epub",
    L".apk", L".jar", L".war", L".ipa",
    /* Other */
    L".pdf", NULL
};

static bool _ext_in_list(const wchar_t *ext, const wchar_t **list) {
    for (int i = 0; list[i]; i++) {
        if (_wcsicmp(ext, list[i]) == 0) return true;
    }
    return false;
}

/* -- Should-compress decision -------------------------------- */

bool kwarp_should_compress(const wchar_t *filename, u64 fileSize, int mode) {
    if (mode == KWARP_COMPRESS_OFF) return false;
    if (mode == KWARP_COMPRESS_ALL) return true;

    /* COMPRESS_AUTO decision tree */
    const wchar_t *ext = wcsrchr(filename, L'.');
    if (ext) {
        if (_ext_in_list(ext, _always_compress_exts)) return true;
        if (_ext_in_list(ext, _never_compress_exts)) return false;
    }

    /* Small files: always compress */
    if (fileSize < 128) return true;

    /* Entropy sampling from middle of file */
    /* Caller should use kwarp_shannon_entropy on a sample;
     * here we return true and let the per-segment opt-out handle bloating */
    return true;
}

/* -- zlib blob compress/decompress --------------------------- */

bool kwarp_zlib_compress(const u8 *in, size_t inLen, u8 *out, size_t *outLen) {
    uLongf destLen = (uLongf)*outLen;
    int ret = compress2(out, &destLen, in, (uLong)inLen, 6);
    if (ret != Z_OK) return false;
    *outLen = (size_t)destLen;
    return true;
}

bool kwarp_zlib_decompress(const u8 *in, size_t inLen, u8 *out,
                           size_t outBufLen, size_t *outLen) {
    uLongf destLen = (uLongf)outBufLen;
    int ret = uncompress(out, &destLen, in, (uLong)inLen);
    if (ret != Z_OK) return false;
    *outLen = (size_t)destLen;
    return true;
}

/* -- zlib stream compress (file->file) ------------------------ */

u64 kwarp_zlib_compress_stream(HANDLE hIn, HANDLE hOut, u64 length) {
    const size_t BUF = 64 * 1024;
    u8 *inBuf = (u8 *)malloc(BUF);
    u8 *outBuf = (u8 *)malloc(BUF);
    if (!inBuf || !outBuf) { free(inBuf); free(outBuf); return 0; }

    z_stream strm = { 0 };
    if (deflateInit(&strm, 6) != Z_OK) { free(inBuf); free(outBuf); return 0; }

    u64 remaining = length;
    u64 totalWritten = 0;
    bool ok = true;
    bool finished = false;

    while (!finished) {
        if (strm.avail_in == 0 && remaining > 0) {
            DWORD toRead = (remaining > BUF) ? (DWORD)BUF : (DWORD)remaining;
            DWORD bytesRead = 0;
            if (!ReadFile(hIn, inBuf, toRead, &bytesRead, NULL) || bytesRead == 0) {
                ok = false; break;
            }
            strm.next_in = inBuf;
            strm.avail_in = bytesRead;
            remaining -= bytesRead;
        }

        strm.next_out = outBuf;
        strm.avail_out = (uInt)BUF;
        int flush = (remaining == 0) ? Z_FINISH : Z_NO_FLUSH;
        int ret = deflate(&strm, flush);
        if (ret == Z_STREAM_ERROR) { ok = false; break; }

        DWORD have = (DWORD)(BUF - strm.avail_out);
        if (have > 0) {
            DWORD written = 0;
            if (!WriteFile(hOut, outBuf, have, &written, NULL) || written != have) {
                ok = false; break;
            }
            totalWritten += have;
        }
        if (ret == Z_STREAM_END) finished = true;
    }

    deflateEnd(&strm);
    free(inBuf);
    free(outBuf);
    return ok ? totalWritten : 0;
}

/* -- zlib stream decompress (file->file) ---------------------- */

bool kwarp_zlib_decompress_stream(HANDLE hIn, HANDLE hOut, u64 compLen, u64 origLen) {
    const size_t BUF = 64 * 1024;
    u8 *inBuf = (u8 *)malloc(BUF);
    u8 *outBuf = (u8 *)malloc(BUF);
    if (!inBuf || !outBuf) { free(inBuf); free(outBuf); return false; }

    z_stream strm = { 0 };
    if (inflateInit(&strm) != Z_OK) { free(inBuf); free(outBuf); return false; }

    u64 remaining = compLen;
    u64 totalWritten = 0;
    bool ok = true;

    while (ok) {
        if (strm.avail_in == 0 && remaining > 0) {
            DWORD toRead = (remaining > BUF) ? (DWORD)BUF : (DWORD)remaining;
            DWORD bytesRead = 0;
            if (!ReadFile(hIn, inBuf, toRead, &bytesRead, NULL) || bytesRead == 0) {
                ok = false; break;
            }
            strm.next_in = inBuf;
            strm.avail_in = bytesRead;
            remaining -= bytesRead;
        }

        strm.next_out = outBuf;
        strm.avail_out = (uInt)BUF;
        int ret = inflate(&strm, Z_NO_FLUSH);
        if (ret == Z_STREAM_ERROR || ret == Z_DATA_ERROR || ret == Z_MEM_ERROR) {
            ok = false; break;
        }

        DWORD have = (DWORD)(BUF - strm.avail_out);
        if (have > 0) {
            DWORD written = 0;
            if (!WriteFile(hOut, outBuf, have, &written, NULL) || written != have) {
                ok = false; break;
            }
            totalWritten += have;
        }
        if (ret == Z_STREAM_END) break;
        if (strm.avail_in == 0 && remaining == 0) break;
    }

    inflateEnd(&strm);
    free(inBuf);
    free(outBuf);
    return ok && (totalWritten == origLen);
}
