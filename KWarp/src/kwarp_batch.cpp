/*
 * kwarp_batch.cpp - Batch/folder processing operations
 *
 * Features: recursive warp, folder rename, Encrypt.log, .kvh_folders.map
 */

#include "../include/kwarp.h"
#include <shlwapi.h>
#include <string.h>
#include <algorithm>
#include <map>
#include <set>

#pragma comment(lib, "shlwapi.lib")

/* -- Helper: check magic bytes at file start ----------------- */

static bool HasKwarpMagic(const wchar_t *path) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return false;
    u8 buf[4] = { 0 };
    DWORD rd;
    ReadFile(hf, buf, 4, &rd, NULL);
    CloseHandle(hf);
    return (memcmp(buf, KWARP_MAGIC_COPY_V2, 4) == 0 ||
            memcmp(buf, KWARP_MAGIC_INPLACE_V2, 4) == 0);
}

/* -- Helper: should skip this filename ----------------------- */

static bool IsSpecialFile(const wchar_t *name) {
    return (_wcsicmp(name, KWARP_ENCRYPT_LOG) == 0 ||
            _wcsicmp(name, KWARP_FOLDER_MAP) == 0);
}

/* -- Helper: should skip file (4-layer check) ---------------- */

static bool ShouldSkipFile(const wchar_t *filePath, const wchar_t *fileName,
                           const wchar_t *warpExt,
                           const std::set<std::wstring> &loggedOrigNames) {
    /* Layer 0: special filenames */
    if (IsSpecialFile(fileName)) return true;

    /* Layer 1: extension match */
    const wchar_t *fext = wcsrchr(fileName, L'.');
    if (fext && _wcsicmp(fext, warpExt) == 0) return true;

    /* Layer 2: original name already in Encrypt.log */
    if (!loggedOrigNames.empty() && loggedOrigNames.count(std::wstring(fileName)))
        return true;

    /* Layer 3: magic bytes */
    if (HasKwarpMagic(filePath)) return true;

    return false;
}

/* -- Helper: get current time as formatted string ------------ */

static std::string GetTimestamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[64];
    sprintf(buf, "%04d-%02d-%02d %02d:%02d:%02d",
            st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

/* -- Helper: parse existing Encrypt.log for logged names ----- */

static void ParseLoggedNames(const u8 *logData, size_t logLen,
                             std::set<std::wstring> &loggedOrigNames) {
    /* Parse lines looking for "<origName>  ->  <newName>" patterns */
    /* We store the ORIGINAL names so we can skip re-warping them */
    std::string text((const char *)logData, logLen);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;

        size_t arrow = line.find("  ->  ");
        if (arrow == std::string::npos) continue;

        /* Extract original name (trim leading whitespace/indentation) */
        std::string origName = line.substr(0, arrow);
        size_t start = origName.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        origName = origName.substr(start);

        if (!origName.empty())
            loggedOrigNames.insert(kwarp_utf8_to_wide(origName.c_str()));
    }
}

/* -- Recursive warp: collect files and build tree ------------ */

struct WarpContext {
    const char *password;
    int kdf;
    u32 encSize;
    bool inplace;
    const wchar_t *ext;
    const wchar_t *warpExt;
    const wchar_t *outRoot;  /* output root dir to skip during source enumeration */
    std::set<std::wstring> loggedNames;
    const KWarpOptions *opts;
};

static void RecursiveWarp(const wchar_t *srcDir, const wchar_t *outDir,
                          WarpContext &ctx, KWarpMapping &node, int depth) {
    wchar_t search[MAX_PATH];
    swprintf(search, MAX_PATH, L"%s\\*", srcDir);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    /* Collect subdirectories and files separately */
    std::vector<std::wstring> subDirs;
    std::vector<std::wstring> files;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!IsSpecialFile(fd.cFileName)) {
                /* Skip the output directory if it's inside the source */
                wchar_t subPath[MAX_PATH];
                swprintf(subPath, MAX_PATH, L"%s\\%s", srcDir, fd.cFileName);
                if (ctx.outRoot && _wcsicmp(subPath, ctx.outRoot) == 0) continue;
                subDirs.push_back(fd.cFileName);
            }
        } else {
            files.push_back(fd.cFileName);
        }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    /* Process files in this directory */
    for (const auto &fname : files) {
        wchar_t filePath[MAX_PATH];
        swprintf(filePath, MAX_PATH, L"%s\\%s", srcDir, fname.c_str());

        if (ShouldSkipFile(filePath, fname.c_str(), ctx.warpExt, ctx.loggedNames))
            continue;

        wchar_t outName[MAX_PATH] = { 0 };
        LogMsg(L"%*sEncrypting: %s", depth * 2, L"", fname.c_str());
        if (kwarp_warp_file(filePath, outDir, ctx.password, ctx.kdf, ctx.encSize,
                            ctx.inplace, ctx.ext, ctx.opts, outName, MAX_PATH)) {
            KWarpMapping entry;
            entry.origName = fname;
            entry.newName = outName;
            entry.isFolder = false;
            node.children.push_back(entry);
        }
    }

    /* Recurse into subdirectories */
    for (const auto &dirName : subDirs) {
        /* Skip folders already logged (already processed in previous run) */
        if (!ctx.loggedNames.empty() && ctx.loggedNames.count(dirName))
            continue;

        wchar_t subSrcPath[MAX_PATH];
        swprintf(subSrcPath, MAX_PATH, L"%s\\%s", srcDir, dirName.c_str());

        /* For copy mode, create corresponding output subfolder */
        wchar_t subOutPath[MAX_PATH];
        if (!ctx.inplace) {
            swprintf(subOutPath, MAX_PATH, L"%s\\%s", outDir, dirName.c_str());
            CreateDirectoryW(subOutPath, NULL);
        } else {
            wcscpy(subOutPath, subSrcPath);
        }

        KWarpMapping dirEntry;
        dirEntry.origName = dirName;
        dirEntry.isFolder = true;

        RecursiveWarp(subSrcPath, subOutPath, ctx, dirEntry, depth + 1);

        node.children.push_back(dirEntry);
    }
}

/* -- Rename subfolders (deepest-first) ----------------------- */

struct FolderRenameEntry {
    std::wstring fullPath;
    int depth;
};

static void CollectSubfolders(const wchar_t *basePath, int baseDepth,
                              std::vector<FolderRenameEntry> &entries) {
    wchar_t search[MAX_PATH];
    swprintf(search, MAX_PATH, L"%s\\*", basePath);

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (IsSpecialFile(fd.cFileName)) continue;

        /* Skip folders that are already timestamp-named (all digits or digits_suffix) */
        bool isTimestamp = true;
        for (const wchar_t *c = fd.cFileName; *c; c++) {
            if (!iswdigit(*c) && *c != L'_') { isTimestamp = false; break; }
        }
        if (isTimestamp) continue;

        wchar_t subPath[MAX_PATH];
        swprintf(subPath, MAX_PATH, L"%s\\%s", basePath, fd.cFileName);

        /* Recurse first to collect deeper folders */
        CollectSubfolders(subPath, baseDepth + 1, entries);

        FolderRenameEntry entry;
        entry.fullPath = subPath;
        entry.depth = baseDepth + 1;
        entries.push_back(entry);
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
}

static void RenameSubfolders(const wchar_t *basePath,
                             std::vector<std::pair<std::string, std::string>> &mapEntries,
                             KWarpMapping &tree) {
    std::vector<FolderRenameEntry> entries;
    CollectSubfolders(basePath, 0, entries);

    /* Sort deepest first */
    std::sort(entries.begin(), entries.end(),
              [](const FolderRenameEntry &a, const FolderRenameEntry &b) {
                  return a.depth > b.depth;
              });

    size_t baseLen = wcslen(basePath);

    for (auto &entry : entries) {
        wchar_t *lastSlash = (wchar_t *)wcsrchr(entry.fullPath.c_str(), L'\\');
        if (!lastSlash) continue;

        std::wstring parentDir(entry.fullPath.c_str(), lastSlash - entry.fullPath.c_str());
        std::wstring origName(lastSlash + 1);

        std::wstring newName = kwarp_generate_timestamp_name(parentDir.c_str(), NULL);
        wchar_t newPath[MAX_PATH];
        swprintf(newPath, MAX_PATH, L"%s\\%s", parentDir.c_str(), newName.c_str());

        if (MoveFileW(entry.fullPath.c_str(), newPath)) {
            /* Build relative path using the FINAL new path relative to base */
            std::wstring relNew = std::wstring(newPath + baseLen + 1);
            std::string relNewUtf8 = kwarp_wide_to_utf8(relNew.c_str());
            std::string origNameUtf8 = kwarp_wide_to_utf8(origName.c_str());

            /* Replace backslashes with forward slashes */
            for (char &c : relNewUtf8) if (c == '\\') c = '/';

            mapEntries.push_back({ relNewUtf8, origNameUtf8 });
            LogMsg(L"  Renamed folder: %s -> %s", origName.c_str(), newName.c_str());

            /* Update remaining FolderRenameEntry paths that reference the old path */
            std::wstring oldPrefix = entry.fullPath + L"\\";
            std::wstring newPrefix = std::wstring(newPath) + L"\\";
            for (auto &other : entries) {
                if (other.fullPath.compare(0, oldPrefix.size(), oldPrefix) == 0) {
                    other.fullPath = newPrefix + other.fullPath.substr(oldPrefix.size());
                }
            }

            /* Update already-pushed map entry keys that reference old relative path */
            std::wstring oldRel = std::wstring(entry.fullPath.c_str() + baseLen + 1);
            std::string oldRelUtf8 = kwarp_wide_to_utf8(oldRel.c_str());
            for (char &c : oldRelUtf8) if (c == '\\') c = '/';
            std::string oldRelPrefix = oldRelUtf8 + "/";

            for (auto &m : mapEntries) {
                if (m.first.compare(0, oldRelPrefix.size(), oldRelPrefix) == 0) {
                    m.first = relNewUtf8 + "/" + m.first.substr(oldRelPrefix.size());
                }
            }
        }
    }
}

/* -- Apply folder renames to mapping tree -------------------- */

static void ApplyFolderRenames(KWarpMapping &node,
                               const std::vector<std::pair<std::string, std::string>> &mapEntries) {
    for (auto &child : node.children) {
        if (!child.isFolder) continue;
        /* Find a rename entry whose original name matches */
        std::string origUtf8 = kwarp_wide_to_utf8(child.origName.c_str());
        for (const auto &me : mapEntries) {
            /* me.second is the original name; check if it matches */
            if (me.second == origUtf8) {
                /* Extract just the basename from me.first */
                std::string relPath = me.first;
                size_t lastSlash = relPath.rfind('/');
                std::string baseName = (lastSlash != std::string::npos)
                    ? relPath.substr(lastSlash + 1) : relPath;
                child.newName = kwarp_utf8_to_wide(baseName.c_str());
                break;
            }
        }
        /* Recurse into children */
        ApplyFolderRenames(child, mapEntries);
    }
}

/* -- Build tree text for Encrypt.log ------------------------- */

static void BuildTreeText(const KWarpMapping &node, std::string &out, int indent) {
    for (const auto &child : node.children) {
        for (int i = 0; i < indent; i++) out += "    ";

        std::string origUtf8 = kwarp_wide_to_utf8(child.origName.c_str());
        std::string newUtf8 = kwarp_wide_to_utf8(child.newName.c_str());

        out += origUtf8 + "  ->  " + newUtf8 + "\n";

        if (child.isFolder && !child.children.empty()) {
            BuildTreeText(child, out, indent + 1);
        }
    }
}

/* -- .kvh_folders.map: write --------------------------------- */

bool kwarp_write_folder_map(const wchar_t *basePath, const char *password,
                            const std::vector<std::pair<std::string, std::string>> &mappings) {
    if (mappings.empty()) return true;

    /* Build JSON content */
    std::string json = "{";
    for (size_t i = 0; i < mappings.size(); i++) {
        if (i > 0) json += ",";
        json += "\"" + mappings[i].first + "\":\"" + mappings[i].second + "\"";
    }
    json += "}";

    /* Derive key: PBKDF2-HMAC-SHA256(password, SHA256(basePath + "folder_mapping")[:16], 10000) */
    std::string saltInput = kwarp_wide_to_utf8(basePath) + "folder_mapping";
    u8 saltHash[32];
    kwarp_sha256((u8 *)saltInput.c_str(), saltInput.size(), saltHash);
    u8 salt[16];
    memcpy(salt, saltHash, 16);

    /* PBKDF2 key derivation */
    BCRYPT_ALG_HANDLE hAlg = NULL;
    u8 key[32];
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        NTSTATUS status = BCryptDeriveKeyPBKDF2(hAlg, (PUCHAR)password, (ULONG)strlen(password),
                                                 salt, 16, 10000, key, 32, 0);
        ok = (status == 0);
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    if (!ok) return false;

    /* Encrypt with AES-GCM */
    u8 nonce[12];
    kwarp_random(nonce, 12);
    u8 tag[16];
    size_t dataLen = json.size();
    u8 *cipher = (u8 *)malloc(dataLen);
    if (!kwarp_aes_gcm_encrypt(key, 32, nonce, 12, (u8 *)json.c_str(), dataLen, cipher, tag)) {
        free(cipher);
        SecureZeroMemory(key, 32);
        return false;
    }

    /* Write: nonce(12) || tag(16) || ciphertext */
    wchar_t mapPath[MAX_PATH];
    swprintf(mapPath, MAX_PATH, L"%s\\%s", basePath, KWARP_FOLDER_MAP);

    HANDLE hOut = CreateFileW(mapPath, GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hOut == INVALID_HANDLE_VALUE) {
        free(cipher);
        SecureZeroMemory(key, 32);
        return false;
    }

    DWORD wr;
    WriteFile(hOut, nonce, 12, &wr, NULL);
    WriteFile(hOut, tag, 16, &wr, NULL);
    WriteFile(hOut, cipher, (DWORD)dataLen, &wr, NULL);
    CloseHandle(hOut);

    free(cipher);
    SecureZeroMemory(key, 32);

    /* Hide the file on Windows */
    SetFileAttributesW(mapPath, FILE_ATTRIBUTE_HIDDEN);
    return true;
}

/* -- .kvh_folders.map: read ---------------------------------- */

bool kwarp_read_folder_map(const wchar_t *basePath, const char *password,
                           std::vector<std::pair<std::string, std::string>> &mappings) {
    wchar_t mapPath[MAX_PATH];
    swprintf(mapPath, MAX_PATH, L"%s\\%s", basePath, KWARP_FOLDER_MAP);

    HANDLE hf = CreateFileW(mapPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER fileSize;
    GetFileSizeEx(hf, &fileSize);
    size_t fsize = (size_t)fileSize.QuadPart;
    if (fsize < 28) { CloseHandle(hf); return false; } /* nonce + tag minimum */

    u8 *fileData = (u8 *)malloc(fsize);
    DWORD rd;
    ReadFile(hf, fileData, (DWORD)fsize, &rd, NULL);
    CloseHandle(hf);

    /* Parse: nonce(12) || tag(16) || ciphertext */
    u8 nonce[12], tag[16];
    memcpy(nonce, fileData, 12);
    memcpy(tag, fileData + 12, 16);
    size_t cipherLen = fsize - 28;
    u8 *cipherData = fileData + 28;

    /* Derive key (same as write) */
    std::string saltInput = kwarp_wide_to_utf8(basePath) + "folder_mapping";
    u8 saltHash[32];
    kwarp_sha256((u8 *)saltInput.c_str(), saltInput.size(), saltHash);
    u8 salt[16];
    memcpy(salt, saltHash, 16);

    BCRYPT_ALG_HANDLE hAlg = NULL;
    u8 key[32];
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL,
                                    BCRYPT_ALG_HANDLE_HMAC_FLAG) == 0) {
        NTSTATUS status = BCryptDeriveKeyPBKDF2(hAlg, (PUCHAR)password, (ULONG)strlen(password),
                                                 salt, 16, 10000, key, 32, 0);
        ok = (status == 0);
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    if (!ok) { free(fileData); return false; }

    /* Decrypt */
    u8 *plain = (u8 *)malloc(cipherLen + 1);
    if (!kwarp_aes_gcm_decrypt(key, 32, nonce, 12, cipherData, cipherLen, tag, plain)) {
        free(fileData); free(plain);
        SecureZeroMemory(key, 32);
        return false;
    }
    plain[cipherLen] = '\0';
    free(fileData);
    SecureZeroMemory(key, 32);

    /* Parse JSON: {"key":"value", ...} */
    char *json = (char *)plain;
    char *p = json;
    while ((p = strstr(p, "\"")) != NULL) {
        p++;
        char *keyEnd = strchr(p, '"');
        if (!keyEnd) break;
        std::string key_str(p, keyEnd - p);
        p = keyEnd + 1;

        p = strstr(p, "\"");
        if (!p) break;
        p++;
        char *valEnd = strchr(p, '"');
        if (!valEnd) break;
        std::string val_str(p, valEnd - p);
        p = valEnd + 1;

        mappings.push_back({ key_str, val_str });
    }

    free(plain);
    return true;
}

/* -- Restore subfolders from .kvh_folders.map ---------------- */

bool kwarp_restore_subfolders(const wchar_t *basePath, const char *password) {
    std::vector<std::pair<std::string, std::string>> mappings;
    if (!kwarp_read_folder_map(basePath, password, mappings))
        return false;

    if (mappings.empty()) return true;

    /* Sort shallowest first (by slash count in key) for rename */
    std::sort(mappings.begin(), mappings.end(),
              [](const std::pair<std::string, std::string> &a,
                 const std::pair<std::string, std::string> &b) {
                  int da = (int)std::count(a.first.begin(), a.first.end(), '/');
                  int db = (int)std::count(b.first.begin(), b.first.end(), '/');
                  return da < db;
              });

    std::wstring base(basePath);
    for (const auto &entry : mappings) {
        /* entry.first = renamed relative path (forward slashes)
           entry.second = original folder name */
        std::wstring relPath = kwarp_utf8_to_wide(entry.first.c_str());
        /* Convert forward slashes to backslashes */
        for (wchar_t &c : relPath) if (c == L'/') c = L'\\';

        wchar_t currentPath[MAX_PATH];
        swprintf(currentPath, MAX_PATH, L"%s\\%s", basePath, relPath.c_str());

        /* Build target path: same parent, original name */
        wchar_t *lastSlash = wcsrchr(currentPath, L'\\');
        if (!lastSlash) continue;
        std::wstring parentDir(currentPath, lastSlash - currentPath);
        std::wstring origName = kwarp_utf8_to_wide(entry.second.c_str());

        wchar_t targetPath[MAX_PATH];
        swprintf(targetPath, MAX_PATH, L"%s\\%s", parentDir.c_str(), origName.c_str());

        /* Handle collision */
        if (GetFileAttributesW(targetPath) != INVALID_FILE_ATTRIBUTES) {
            for (int i = 1; i < 100; i++) {
                swprintf(targetPath, MAX_PATH, L"%s\\%s_%d", parentDir.c_str(), origName.c_str(), i);
                if (GetFileAttributesW(targetPath) == INVALID_FILE_ATTRIBUTES) break;
            }
        }

        if (MoveFileW(currentPath, targetPath)) {
            LogMsg(L"  Restored folder: %s -> %s", relPath.c_str(), origName.c_str());
        }
    }

    /* Delete .kvh_folders.map after successful restore */
    wchar_t mapPath[MAX_PATH];
    swprintf(mapPath, MAX_PATH, L"%s\\%s", basePath, KWARP_FOLDER_MAP);
    SetFileAttributesW(mapPath, FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(mapPath);

    return true;
}

/* -- Process Warp (encrypt) ---------------------------------- */

void kwarp_process_warp(const wchar_t *path, const char *password,
                        int kdf, u32 encSize, bool inplace, const wchar_t *ext,
                        const KWarpOptions *opts) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    const wchar_t *useExt = (ext && ext[0]) ? ext : KWARP_DEFAULT_EXT;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        if (!inplace) {
            swprintf(outDir, MAX_PATH, L"%s\\warped", path);
            CreateDirectoryW(outDir, NULL);
        } else {
            wcscpy(outDir, path);
        }

        /* Pre-check: try to decrypt existing Encrypt.log */
        std::string existingLogText;
        std::set<std::wstring> loggedNames;
        {
            wchar_t logPath[MAX_PATH];
            swprintf(logPath, MAX_PATH, L"%s\\%s", outDir, KWARP_ENCRYPT_LOG);
            if (GetFileAttributesW(logPath) != INVALID_FILE_ATTRIBUTES) {
                u8 *logBuf = NULL;
                size_t logLen = 0;
                if (kwarp_unwarp_to_buffer(logPath, password, &logBuf, &logLen)) {
                    existingLogText.assign((char *)logBuf, logLen);
                    ParseLoggedNames(logBuf, logLen, loggedNames);
                    free(logBuf);
                } else {
                    LogMsg(L"ERROR: Password does not match existing Encrypt.log. Operation aborted.");
                    return;
                }
            }
        }

        LogMsg(L"Warping folder%s: %s", inplace ? L" (in-place)" : L"", path);

        /* Phase 1: Recursive file warp */
        WarpContext ctx;
        ctx.password = password;
        ctx.kdf = kdf;
        ctx.encSize = encSize;
        ctx.inplace = inplace;
        ctx.ext = ext;
        ctx.warpExt = useExt;
        ctx.outRoot = inplace ? NULL : outDir;
        ctx.loggedNames = loggedNames;
        ctx.opts = opts;

        KWarpMapping tree;
        tree.origName = L"";
        tree.isFolder = true;

        RecursiveWarp(path, outDir, ctx, tree, 1);

        /* Phase 2: Rename subfolders (deepest-first) */
        const wchar_t *renameBase = inplace ? path : outDir;
        std::vector<std::pair<std::string, std::string>> folderMapEntries;
        RenameSubfolders(renameBase, folderMapEntries, tree);
        ApplyFolderRenames(tree, folderMapEntries);

        /* Phase 3: Write .kvh_folders.map */
        if (!folderMapEntries.empty()) {
            kwarp_write_folder_map(renameBase, password, folderMapEntries);
        }

        /* Phase 4: Build and write Encrypt.log */
        bool hasNewEntries = false;
        for (const auto &child : tree.children) {
            if (!child.newName.empty()) { hasNewEntries = true; break; }
            if (child.isFolder && !child.children.empty()) { hasNewEntries = true; break; }
        }

        if (hasNewEntries) {
            std::string logText = existingLogText;
            if (!logText.empty() && logText.back() != '\n')
                logText += "\n";

            logText += "[" + GetTimestamp() + "] " + kwarp_wide_to_utf8(path) + "\n";
            BuildTreeText(tree, logText, 1);

            wchar_t logPath[MAX_PATH];
            swprintf(logPath, MAX_PATH, L"%s\\%s", outDir, KWARP_ENCRYPT_LOG);
            kwarp_warp_buffer((u8 *)logText.c_str(), logText.size(), logPath,
                             password, kdf, "Encrypt.log");
        }

        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        /* Single file: no log, no folder rename */
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"Warping file%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        kwarp_warp_file(path, dir, password, kdf, encSize, inplace, ext, opts);
    }
}

/* -- Process Unwarp (decrypt) -------------------------------- */

static void RecursiveUnwarp(const wchar_t *srcDir, const wchar_t *outDir,
                            const wchar_t *skipDir,
                            const char *password, bool scanMagic, const wchar_t *useExt) {
    wchar_t search[MAX_PATH];
    if (scanMagic) {
        swprintf(search, MAX_PATH, L"%s\\*", srcDir);
    } else {
        swprintf(search, MAX_PATH, L"%s\\*%s", srcDir, useExt);
    }

    WIN32_FIND_DATAW fd;
    HANDLE hFind = FindFirstFileW(search, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (IsSpecialFile(fd.cFileName)) continue;

            wchar_t filePath[MAX_PATH];
            swprintf(filePath, MAX_PATH, L"%s\\%s", srcDir, fd.cFileName);

            if (scanMagic && !HasKwarpMagic(filePath)) continue;

            LogMsg(L"  Decrypting: %s", fd.cFileName);
            kwarp_unwarp_file(filePath, outDir, password);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }

    /* Recurse into subdirectories */
    wchar_t searchAll[MAX_PATH];
    swprintf(searchAll, MAX_PATH, L"%s\\*", srcDir);
    hFind = FindFirstFileW(searchAll, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (IsSpecialFile(fd.cFileName)) continue;

            wchar_t subSrcPath[MAX_PATH];
            swprintf(subSrcPath, MAX_PATH, L"%s\\%s", srcDir, fd.cFileName);

            /* Skip the output directory */
            if (skipDir && _wcsicmp(subSrcPath, skipDir) == 0) continue;

            /* Create matching output subdirectory (preserving current name) */
            wchar_t subOutPath[MAX_PATH];
            swprintf(subOutPath, MAX_PATH, L"%s\\%s", outDir, fd.cFileName);
            CreateDirectoryW(subOutPath, NULL);

            RecursiveUnwarp(subSrcPath, subOutPath, skipDir, password, scanMagic, useExt);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
}

void kwarp_process_unwarp(const wchar_t *path, const char *password,
                          bool scanMagic, const wchar_t *ext) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    const wchar_t *useExt = (ext && ext[0]) ? ext : KWARP_DEFAULT_EXT;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        swprintf(outDir, MAX_PATH, L"%s\\unwarped", path);
        CreateDirectoryW(outDir, NULL);

        LogMsg(L"Unwarping folder: %s", path);

        RecursiveUnwarp(path, outDir, outDir, password, scanMagic, useExt);

        /* Auto-restore folder names if .kvh_folders.map exists */
        wchar_t mapPath[MAX_PATH];
        swprintf(mapPath, MAX_PATH, L"%s\\%s", path, KWARP_FOLDER_MAP);
        if (GetFileAttributesW(mapPath) != INVALID_FILE_ATTRIBUTES) {
            LogMsg(L"  Restoring folder names...");
            /* Read map from source dir (salt derived from source path) */
            std::vector<std::pair<std::string, std::string>> mappings;
            if (kwarp_read_folder_map(path, password, mappings)) {
                /* Sort deepest-first for restore (children before parents) */
                std::sort(mappings.begin(), mappings.end(),
                    [](const std::pair<std::string, std::string> &a,
                       const std::pair<std::string, std::string> &b) {
                        int da = (int)std::count(a.first.begin(), a.first.end(), '/');
                        int db = (int)std::count(b.first.begin(), b.first.end(), '/');
                        return da > db;
                    });

                /* Apply renames in the output dir */
                for (const auto &entry : mappings) {
                    std::wstring relPath = kwarp_utf8_to_wide(entry.first.c_str());
                    for (wchar_t &c : relPath) if (c == L'/') c = L'\\';

                    wchar_t currentPath[MAX_PATH];
                    swprintf(currentPath, MAX_PATH, L"%s\\%s", outDir, relPath.c_str());

                    wchar_t *lastSlash = wcsrchr(currentPath, L'\\');
                    if (!lastSlash) continue;
                    std::wstring parentDir(currentPath, lastSlash - currentPath);
                    std::wstring origName = kwarp_utf8_to_wide(entry.second.c_str());

                    wchar_t targetPath[MAX_PATH];
                    swprintf(targetPath, MAX_PATH, L"%s\\%s", parentDir.c_str(), origName.c_str());

                    if (GetFileAttributesW(targetPath) != INVALID_FILE_ATTRIBUTES) {
                        for (int i = 1; i < 100; i++) {
                            swprintf(targetPath, MAX_PATH, L"%s\\%s_%d",
                                     parentDir.c_str(), origName.c_str(), i);
                            if (GetFileAttributesW(targetPath) == INVALID_FILE_ATTRIBUTES) break;
                        }
                    }

                    if (GetFileAttributesW(currentPath) != INVALID_FILE_ATTRIBUTES) {
                        if (MoveFileW(currentPath, targetPath))
                            LogMsg(L"  Restored folder: %s -> %s", relPath.c_str(), origName.c_str());
                    }
                }
            }
        }

        LogMsg(L"Done. Output: %s", outDir);
    } else {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"Unwarping file: %s", wcsrchr(path, L'\\') + 1);
        kwarp_unwarp_file(path, dir, password);
    }
}

/* -- Process ESLock (decrypt) -------------------------------- */

static void eslock_unlock_dir(const wchar_t *path, const wchar_t *outDir,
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
                /* Recurse into subdirectory */
                wchar_t subOut[MAX_PATH];
                if (!inplace) {
                    swprintf(subOut, MAX_PATH, L"%s\\%s", outDir, fd.cFileName);
                    CreateDirectoryW(subOut, NULL);
                } else {
                    wcscpy(subOut, filePath);
                }
                eslock_unlock_dir(filePath, subOut, password, inplace);
                continue;
            }
            const wchar_t *fext = wcsrchr(fd.cFileName, L'.');
            if (!fext || _wcsicmp(fext, L".eslock") != 0) continue;
            LogMsg(L"  Unlocking: %s", fd.cFileName);
            kwarp_unlock_eslock(filePath, outDir, password, inplace);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
}

void kwarp_process_eslock(const wchar_t *path, const char *password, bool inplace) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        wchar_t outDir[MAX_PATH];
        if (!inplace) {
            /* Output folder: path_unlock, path_unlock_01, _02, ... */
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

        eslock_unlock_dir(path, outDir, password, inplace);
        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"Unlocking ESLock%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        kwarp_unlock_eslock(path, dir, password, inplace);
    }
}

/* -- Process ESLock Encrypt ---------------------------------- */

static void eslock_lock_dir(const wchar_t *path, const wchar_t *outDir,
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
                eslock_lock_dir(filePath, subOut, password, blockSize, inplace);
                continue;
            }
            const wchar_t *fext = wcsrchr(fd.cFileName, L'.');
            if (fext && _wcsicmp(fext, L".eslock") == 0) continue;

            LogMsg(L"  Locking: %s", fd.cFileName);
            kwarp_lock_eslock(filePath, outDir, password, blockSize, inplace);
        } while (FindNextFileW(hFind, &fd));
        FindClose(hFind);
    }
}

void kwarp_process_eslock_enc(const wchar_t *path, const char *password,
                              u32 blockSize, bool inplace) {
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

        eslock_lock_dir(path, outDir, password, blockSize, inplace);
        LogMsg(L"Done.%s", inplace ? L"" : outDir);
    } else {
        wchar_t dir[MAX_PATH];
        wcscpy(dir, path);
        wchar_t *lastSlash = wcsrchr(dir, L'\\');
        if (lastSlash) *lastSlash = L'\0';

        LogMsg(L"ES Locking%s: %s", inplace ? L" (in-place)" : L"", wcsrchr(path, L'\\') + 1);
        kwarp_lock_eslock(path, dir, password, blockSize, inplace);
    }
}
