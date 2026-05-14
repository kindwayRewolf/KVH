/*
 * kwarp_cli.cpp - Console CLI frontend
 *
 * Usage:
 *   kwarp-cli warp <path> -p <password> [--kdf scrypt|sha256] [--size 1024] [--unit b|kb|mb] [--inplace] [--ext .ks]
 *   kwarp-cli unwarp <path> -p <password> [--ext .ks] [--magic]
 *   kwarp-cli eslock <path> [-p <password>] [--size 1024] [--inplace]
 *   kwarp-cli unlock <path> [-p <password>] [--inplace]
 */

#include "../include/kwarp.h"
#include <stdio.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <conio.h>

#include <string>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "shell32.lib")

/* -- CLI Log Callback ---------------------------------------- */

static void CliLogCallback(const wchar_t *msg) {
    wprintf(L"%s\n", msg);
}

/* -- Read password from stdin (masked) ----------------------- */

static std::string ReadPassword() {
    wprintf(L"Password: ");
    std::string pw;
    int ch;
    while ((ch = _getch()) != '\r' && ch != '\n') {
        if (ch == '\b' || ch == 127) {
            if (!pw.empty()) pw.pop_back();
        } else if (ch >= 32) {
            pw += (char)ch;
        }
    }
    wprintf(L"\n");
    return pw;
}

/* -- Argument parsing helpers -------------------------------- */

static const wchar_t *FindArg(int argc, wchar_t *argv[], const wchar_t *name) {
    for (int i = 0; i < argc - 1; i++) {
        if (_wcsicmp(argv[i], name) == 0) return argv[i + 1];
    }
    return NULL;
}

static bool HasFlag(int argc, wchar_t *argv[], const wchar_t *name) {
    for (int i = 0; i < argc; i++) {
        if (_wcsicmp(argv[i], name) == 0) return true;
    }
    return false;
}

/* -- Usage --------------------------------------------------- */

static void PrintUsage() {
    wprintf(
        L"KWarp CLI - File Stealth Encryption Tool\n"
        L"\n"
        L"Usage:\n"
        L"  kwarp-cli warp <path> -p <password> [options]\n"
        L"  kwarp-cli unwarp <path> -p <password> [options]\n"
        L"  kwarp-cli eslock <path> [-p <password>] [options]\n"
        L"  kwarp-cli unlock <path> [-p <password>] [options]\n"
        L"\n"
        L"Options:\n"
        L"  -p <password>      Password (omit to be prompted)\n"
        L"  --kdf scrypt|sha256  Key derivation (default: scrypt)\n"
        L"  --size <n>         Encrypt head size value (default: 1024)\n"
        L"  --unit b|kb|mb     Size unit (default: b)\n"
        L"  --inplace          Encrypt/decrypt in-place\n"
        L"  --ext <.ext>       Output file extension (default: .ks)\n"
        L"  --magic            Scan by magic bytes instead of extension\n"
        L"  --compress off|auto|all  Compression mode (default: off)\n"
        L"  --enhanced         Enable password enhancement\n"
        L"  --encrypt-tail     Encrypt tail region\n"
        L"  --obfuscate        Body obfuscation (in-place only)\n"
        L"\n"
    );
}

/* -- Entry point --------------------------------------------- */

int wmain(int argc, wchar_t *argv[]) {
    _setmode(_fileno(stdout), _O_U16TEXT);
    _setmode(_fileno(stderr), _O_U16TEXT);

    kwarp_set_log(CliLogCallback);

    if (argc < 3) {
        PrintUsage();
        return 1;
    }

    const wchar_t *cmd = argv[1];
    const wchar_t *path = argv[2];

    /* Get password */
    const wchar_t *pwArg = FindArg(argc, argv, L"-p");
    std::string password;
    if (pwArg) {
        password = kwarp_wide_to_utf8(pwArg);
    } else {
        password = ReadPassword();
    }

    bool inplace = HasFlag(argc, argv, L"--inplace");

    if (_wcsicmp(cmd, L"warp") == 0) {
        /* Parse KDF */
        int kdf = KWARP_KDF_SCRYPT;
        const wchar_t *kdfArg = FindArg(argc, argv, L"--kdf");
        if (kdfArg && _wcsicmp(kdfArg, L"sha256") == 0) kdf = KWARP_KDF_SHA256;

        /* Parse size */
        u32 size = KWARP_DEFAULT_ENCRYPT_SIZE;
        const wchar_t *sizeArg = FindArg(argc, argv, L"--size");
        if (sizeArg) size = (u32)_wtoi(sizeArg);

        /* Parse unit */
        const wchar_t *unitArg = FindArg(argc, argv, L"--unit");
        if (unitArg) {
            if (_wcsicmp(unitArg, L"kb") == 0) size *= 1024;
            else if (_wcsicmp(unitArg, L"mb") == 0) size *= 1024 * 1024;
        }
        if (size < 64) size = 64;

        /* Parse extension */
        const wchar_t *extArg = FindArg(argc, argv, L"--ext");
        const wchar_t *ext = extArg ? extArg : KWARP_DEFAULT_EXT;

        /* Parse new options */
        KWarpOptions opts;
        const wchar_t *compArg = FindArg(argc, argv, L"--compress");
        if (compArg) {
            if (_wcsicmp(compArg, L"auto") == 0) opts.compressMode = KWARP_COMPRESS_AUTO;
            else if (_wcsicmp(compArg, L"all") == 0) opts.compressMode = KWARP_COMPRESS_ALL;
        }
        if (HasFlag(argc, argv, L"--enhanced")) opts.enhanced = true;
        if (HasFlag(argc, argv, L"--encrypt-tail")) opts.encryptTail = true;
        if (HasFlag(argc, argv, L"--obfuscate")) opts.obfuscateBody = true;

        if (password.empty()) {
            wprintf(L"Error: password required for warp\n");
            return 1;
        }

        kwarp_process_warp(path, password.c_str(), kdf, size, inplace, ext, &opts);

    } else if (_wcsicmp(cmd, L"unwarp") == 0) {
        bool magic = HasFlag(argc, argv, L"--magic");
        const wchar_t *extArg = FindArg(argc, argv, L"--ext");
        const wchar_t *ext = extArg ? extArg : KWARP_DEFAULT_EXT;

        if (password.empty()) {
            wprintf(L"Error: password required for unwarp\n");
            return 1;
        }

        kwarp_process_unwarp(path, password.c_str(), magic, ext);

    } else if (_wcsicmp(cmd, L"eslock") == 0) {
        u32 size = KWARP_DEFAULT_ENCRYPT_SIZE;
        const wchar_t *sizeArg = FindArg(argc, argv, L"--size");
        if (sizeArg) size = (u32)_wtoi(sizeArg);

        const wchar_t *unitArg = FindArg(argc, argv, L"--unit");
        if (unitArg) {
            if (_wcsicmp(unitArg, L"kb") == 0) size *= 1024;
            else if (_wcsicmp(unitArg, L"mb") == 0) size *= 1024 * 1024;
        }

        kwarp_process_eslock_enc(path, password.c_str(), size, inplace);

    } else if (_wcsicmp(cmd, L"unlock") == 0) {
        kwarp_process_eslock(path, password.c_str(), inplace);

    } else {
        wprintf(L"Unknown command: %s\n", cmd);
        PrintUsage();
        return 1;
    }

    SecureZeroMemory(&password[0], password.size());
    return 0;
}
