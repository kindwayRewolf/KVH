/*
 * kwarp_gui.cpp - Win32 GUI frontend
 */

#include "../include/kwarp.h"
#include <windowsx.h>
#include <shellapi.h>
#include <commdlg.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <stdio.h>
#include <wchar.h>

#include <vector>
#include <string>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")

/* -- Control IDs --------------------------------------------- */

#define IDC_LOG             4001
#define IDC_BTN_WARP        4002
#define IDC_BTN_UNWARP      4003
#define IDC_BTN_ESLOCK      4004
#define IDC_EDIT_PW         4005
#define IDC_CHK_SCRYPT      4006
#define IDC_LABEL_PW        4007
#define IDC_PROGRESS        4008
#define IDC_BTN_BROWSE      4009
#define IDC_EDIT_SIZE       4010
#define IDC_LABEL_SIZE      4011
#define IDC_LABEL_DROP      4012
#define IDC_CHK_INPLACE     4013
#define IDC_BTN_ESLOCK_ENC  4014
#define IDC_COMBO_UNIT      4015
#define IDC_EDIT_EXT        4016
#define IDC_LABEL_EXT       4017
#define IDC_CHK_MAGIC       4018
#define IDC_CHK_COMPRESS    4019
#define IDC_CHK_ENHANCED    4020
#define IDC_CHK_ENCTAIL     4021
#define IDC_CHK_OBFUSCATE   4022

/* Menu */
#define IDM_OPEN            5001
#define IDM_EXIT            5002
#define IDM_ABOUT           5003

#define APP_TITLE           L"KWarp"

/* -- Globals ------------------------------------------------- */

static HINSTANCE g_hInst;
static HWND g_hWnd;
static HWND g_hLog;
static HWND g_hEditPw;
static HWND g_hEditSize;
static HWND g_hEditExt;
static HWND g_hComboUnit;
static HWND g_hBtnWarp;
static HWND g_hBtnUnwarp;
static HWND g_hBtnEslock;
static HWND g_hBtnEslockEnc;
static HWND g_hBtnBrowse;
static HWND g_hChkScrypt;
static HWND g_hChkInplace;
static HWND g_hChkMagic;
static HWND g_hChkCompress;
static HWND g_hChkEnhanced;
static HWND g_hChkEncTail;
static HWND g_hChkObfuscate;
static HWND g_hProgress;
static HWND g_hLabelDrop;
static HFONT g_hFont;
static HFONT g_hFontMono;
static std::vector<std::wstring> g_dropPaths;

/* -- GUI Log Callback ---------------------------------------- */

static void GuiLogCallback(const wchar_t *msg) {
    int len = GetWindowTextLengthW(g_hLog);
    SendMessageW(g_hLog, EM_SETSEL, len, len);
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)msg);
    int newLen = GetWindowTextLengthW(g_hLog);
    SendMessageW(g_hLog, EM_SETSEL, newLen, newLen);
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)L"\r\n");
    SendMessageW(g_hLog, EM_SCROLLCARET, 0, 0);
}

/* -- Get effective encrypt size (value * unit) --------------- */

static u32 GetEffectiveSize() {
    wchar_t szSize[32] = { 0 };
    GetWindowTextW(g_hEditSize, szSize, 32);
    u32 val = (u32)_wtoi(szSize);
    if (val == 0) val = KWARP_DEFAULT_ENCRYPT_SIZE;

    int sel = (int)SendMessageW(g_hComboUnit, CB_GETCURSEL, 0, 0);
    switch (sel) {
    case 1: val *= 1024; break;        /* KB */
    case 2: val *= 1024 * 1024; break; /* MB */
    default: break;                     /* B */
    }

    /* Clamp: min 64, max 512MB */
    if (val < 64) val = 64;
    if (val > 512 * 1024 * 1024) val = 512 * 1024 * 1024;
    return val;
}

/* -- Get extension from edit --------------------------------- */

static std::wstring GetWarpExt() {
    wchar_t buf[32] = { 0 };
    GetWindowTextW(g_hEditExt, buf, 32);
    if (buf[0] == L'\0') return KWARP_DEFAULT_EXT;
    /* Ensure starts with dot */
    std::wstring ext = buf;
    if (ext[0] != L'.') ext = L"." + ext;
    return ext;
}

/* -- Layout -------------------------------------------------- */

static void LayoutControls() {
    RECT rc;
    GetClientRect(g_hWnd, &rc);
    int W = rc.right;
    int H = rc.bottom;

    int y = 10;
    int labelW = 80;

    /* Password row */
    MoveWindow(GetDlgItem(g_hWnd, IDC_LABEL_PW), 10, y + 4, labelW, 20, TRUE);
    MoveWindow(g_hEditPw, 10 + labelW, y, W - labelW - 160, 24, TRUE);
    MoveWindow(g_hChkScrypt, W - 140, y + 2, 130, 20, TRUE);
    y += 32;

    /* Head size row: [label] [edit] [combo unit] [inplace chk] [ext label] [ext edit] [magic chk] */
    MoveWindow(GetDlgItem(g_hWnd, IDC_LABEL_SIZE), 10, y + 4, labelW, 20, TRUE);
    MoveWindow(g_hEditSize, 10 + labelW, y, 80, 24, TRUE);
    MoveWindow(g_hComboUnit, 10 + labelW + 84, y, 50, 100, TRUE);
    MoveWindow(g_hChkInplace, 10 + labelW + 140, y + 2, 140, 20, TRUE);
    int extX = 10 + labelW + 290;
    MoveWindow(GetDlgItem(g_hWnd, IDC_LABEL_EXT), extX, y + 4, 28, 20, TRUE);
    MoveWindow(g_hEditExt, extX + 30, y, 50, 24, TRUE);
    MoveWindow(g_hChkMagic, extX + 88, y + 2, 130, 20, TRUE);
    y += 32;

    /* Options row: [compress] [enhanced] [encrypt tail] [obfuscate] */
    MoveWindow(g_hChkCompress, 10, y + 2, 130, 20, TRUE);
    MoveWindow(g_hChkEnhanced, 145, y + 2, 100, 20, TRUE);
    MoveWindow(g_hChkEncTail, 250, y + 2, 110, 20, TRUE);
    MoveWindow(g_hChkObfuscate, 365, y + 2, 130, 20, TRUE);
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
            wchar_t pathBuf[4096] = { 0 };
            OPENFILENAMEW ofn = { sizeof(ofn) };
            ofn.hwndOwner = hWnd;
            ofn.lpstrFilter = L"All Files\0*.*\0KWarp Files\0*.ks\0ESLock Files\0*.eslock\0";
            ofn.lpstrFile = pathBuf;
            ofn.nMaxFile = 4096;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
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
        case IDC_BTN_WARP:
        case IDC_BTN_UNWARP:
        case IDC_BTN_ESLOCK:
        case IDC_BTN_ESLOCK_ENC: {
            if (g_dropPaths.empty()) {
                MessageBoxW(hWnd, L"Drag a file/folder or click Browse first.", APP_TITLE, MB_ICONWARNING);
                return 0;
            }
            wchar_t wpw[256] = { 0 };
            GetWindowTextW(g_hEditPw, wpw, 256);
            std::string pw = kwarp_wide_to_utf8(wpw);

            if (pw.empty() && LOWORD(wParam) != IDC_BTN_ESLOCK) {
                MessageBoxW(hWnd, L"Password is required.", APP_TITLE, MB_ICONWARNING);
                return 0;
            }

            int kdf = (SendMessageW(g_hChkScrypt, BM_GETCHECK, 0, 0) == BST_CHECKED) ? KWARP_KDF_SCRYPT : KWARP_KDF_SHA256;
            bool inplace = (SendMessageW(g_hChkInplace, BM_GETCHECK, 0, 0) == BST_CHECKED);
            bool magic = (SendMessageW(g_hChkMagic, BM_GETCHECK, 0, 0) == BST_CHECKED);
            u32 encSize = GetEffectiveSize();
            std::wstring ext = GetWarpExt();

            for (size_t i = 0; i < g_dropPaths.size(); i++) {
                if (LOWORD(wParam) == IDC_BTN_WARP) {
                    KWarpOptions opts;
                    if (SendMessageW(g_hChkCompress, BM_GETCHECK, 0, 0) == BST_CHECKED)
                        opts.compressMode = KWARP_COMPRESS_AUTO;
                    if (SendMessageW(g_hChkEnhanced, BM_GETCHECK, 0, 0) == BST_CHECKED)
                        opts.enhanced = true;
                    if (SendMessageW(g_hChkEncTail, BM_GETCHECK, 0, 0) == BST_CHECKED)
                        opts.encryptTail = true;
                    if (SendMessageW(g_hChkObfuscate, BM_GETCHECK, 0, 0) == BST_CHECKED)
                        opts.obfuscateBody = true;
                    kwarp_process_warp(g_dropPaths[i].c_str(), pw.c_str(), kdf, encSize, inplace, ext.c_str(), &opts);
                } else if (LOWORD(wParam) == IDC_BTN_UNWARP) {
                    kwarp_process_unwarp(g_dropPaths[i].c_str(), pw.c_str(), magic, ext.c_str());
                } else if (LOWORD(wParam) == IDC_BTN_ESLOCK_ENC) {
                    kwarp_process_eslock_enc(g_dropPaths[i].c_str(), pw.c_str(), encSize, inplace);
                } else {
                    kwarp_process_eslock(g_dropPaths[i].c_str(), pw.c_str(), inplace);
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
            MessageBoxW(hWnd, L"KWarp v2.0.0\nFile Stealth Encryption + ESLock\n(c) 2026 Kindway",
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
        mmi->ptMinTrackSize.x = 650;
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

    /* Set logging to GUI */
    kwarp_set_log(GuiLogCallback);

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

    int winW = 800, winH = 520;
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

    /* Strong KDF checkbox */
    g_hChkScrypt = CreateWindowExW(0, L"BUTTON", L"Strong KDF (slow)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 130, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_SCRYPT, hInst, NULL);
    SendMessageW(g_hChkScrypt, BM_SETCHECK, BST_CHECKED, 0);

    /* Head size label */
    CreateWindowExW(0, L"STATIC", L"Head size:",
        WS_CHILD | WS_VISIBLE, 0, 0, 80, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_LABEL_SIZE, hInst, NULL);

    /* Head size edit */
    g_hEditSize = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"1024",
        WS_CHILD | WS_VISIBLE | ES_NUMBER | ES_AUTOHSCROLL,
        0, 0, 80, 24, g_hWnd, (HMENU)(UINT_PTR)IDC_EDIT_SIZE, hInst, NULL);

    /* Unit combobox (B / KB / MB) */
    g_hComboUnit = CreateWindowExW(0, L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
        0, 0, 50, 100, g_hWnd, (HMENU)(UINT_PTR)IDC_COMBO_UNIT, hInst, NULL);
    SendMessageW(g_hComboUnit, CB_ADDSTRING, 0, (LPARAM)L"B");
    SendMessageW(g_hComboUnit, CB_ADDSTRING, 0, (LPARAM)L"KB");
    SendMessageW(g_hComboUnit, CB_ADDSTRING, 0, (LPARAM)L"MB");
    SendMessageW(g_hComboUnit, CB_SETCURSEL, 0, 0); /* Default: Bytes */

    /* In-place checkbox */
    g_hChkInplace = CreateWindowExW(0, L"BUTTON", L"In-place (same dir)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 140, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_INPLACE, hInst, NULL);

    /* Extension label */
    CreateWindowExW(0, L"STATIC", L"Ext:",
        WS_CHILD | WS_VISIBLE, 0, 0, 28, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_LABEL_EXT, hInst, NULL);

    /* Extension edit */
    g_hEditExt = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L".ks",
        WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
        0, 0, 50, 24, g_hWnd, (HMENU)(UINT_PTR)IDC_EDIT_EXT, hInst, NULL);

    /* Scan by magic checkbox */
    g_hChkMagic = CreateWindowExW(0, L"BUTTON", L"Scan by magic",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 130, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_MAGIC, hInst, NULL);

    /* Compress checkbox */
    g_hChkCompress = CreateWindowExW(0, L"BUTTON", L"Compress (auto)",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 130, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_COMPRESS, hInst, NULL);

    /* Enhanced password checkbox */
    g_hChkEnhanced = CreateWindowExW(0, L"BUTTON", L"Enhanced",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 100, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_ENHANCED, hInst, NULL);

    /* Encrypt tail checkbox */
    g_hChkEncTail = CreateWindowExW(0, L"BUTTON", L"Encrypt tail",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 100, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_ENCTAIL, hInst, NULL);

    /* Body obfuscation checkbox */
    g_hChkObfuscate = CreateWindowExW(0, L"BUTTON", L"Obfuscate body",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        0, 0, 120, 20, g_hWnd, (HMENU)(UINT_PTR)IDC_CHK_OBFUSCATE, hInst, NULL);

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

    g_hBtnBrowse = CreateWindowExW(0, L"BUTTON", L"Browse...",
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
