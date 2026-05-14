/*
 * MDviewer - Windows Markdown Viewer
 * Standalone C++ Win32 application for viewing Markdown files.
 * Supports drag-and-drop, file open, and rendered preview.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <windowsx.h>
#include <shellapi.h>
#include <commdlg.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <vector>
#include <string>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shlwapi.lib")

/* ── Constants ─────────────────────────────────────────────── */

#define APP_TITLE       L"MD Viewer"
#define MAX_FILE_SIZE   (8 * 1024 * 1024)

#define IDC_MDVIEW      2001
#define IDM_OPEN        3001
#define IDM_RELOAD      3002
#define IDM_TOGGLE_SRC  3003
#define IDM_EXIT        3004

/* ── Markdown element types ────────────────────────────────── */

enum class MdType {
    Paragraph,
    Heading1,
    Heading2,
    Heading3,
    Heading4,
    CodeBlock,
    CodeInline,
    BulletItem,
    NumberItem,
    BlockQuote,
    HorizontalRule,
    Empty,
    TableRow,
};

struct MdLine {
    MdType type;
    std::wstring text;
    int indent;       /* nesting level for lists */
};

/* ── Globals ───────────────────────────────────────────────── */

static HINSTANCE g_hInst;
static HWND g_hWnd;
static HWND g_hMdView;
static HFONT g_hFontUI;
static HFONT g_hFontMono;
static HFONT g_hFontH1;
static HFONT g_hFontH2;
static HFONT g_hFontH3;
static HFONT g_hFontBold;

static std::vector<MdLine> g_lines;
static std::wstring g_filePath;
static std::wstring g_rawText;
static bool g_showSource = false;

/* Scroll */
static int g_scrollY = 0;
static int g_totalHeight = 0;
static int g_lineHeight = 20;

/* Colors */
#define CLR_BG          RGB(255, 255, 255)
#define CLR_TEXT        RGB(30, 30, 30)
#define CLR_H1          RGB(20, 60, 120)
#define CLR_H2          RGB(30, 80, 140)
#define CLR_H3          RGB(50, 100, 160)
#define CLR_CODE_BG     RGB(245, 245, 245)
#define CLR_CODE_TEXT   RGB(180, 60, 40)
#define CLR_QUOTE_BG    RGB(248, 248, 252)
#define CLR_QUOTE_BAR   RGB(200, 200, 220)
#define CLR_BULLET      RGB(80, 130, 200)
#define CLR_HR          RGB(200, 200, 200)
#define CLR_LINK        RGB(50, 100, 200)

/* ── Forward declarations ──────────────────────────────────── */

static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
static LRESULT CALLBACK MdViewProc(HWND, UINT, WPARAM, LPARAM);
static void ParseMarkdown(const wchar_t *text);
static void PaintMdView(HWND hWnd, HDC hdc);
static void UpdateScrollInfo(HWND hWnd);
static void OpenFile(HWND hWnd);
static void LoadFile(const wchar_t *path);
static void LayoutControls();
static char *ReadFileBytes(const wchar_t *path);

/* ── UTF-8 file reader ─────────────────────────────────────── */

static char *ReadFileBytes(const wchar_t *path) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return nullptr;
    DWORD sz = GetFileSize(hf, NULL);
    if (sz == INVALID_FILE_SIZE || sz > MAX_FILE_SIZE) {
        CloseHandle(hf);
        return nullptr;
    }
    char *buf = (char *)malloc(sz + 1);
    DWORD rd;
    ReadFile(hf, buf, sz, &rd, NULL);
    buf[rd] = '\0';
    CloseHandle(hf);
    return buf;
}

static void LoadFile(const wchar_t *path) {
    char *raw = ReadFileBytes(path);
    if (!raw) {
        MessageBoxW(g_hWnd, L"Failed to read file.", APP_TITLE, MB_ICONERROR);
        return;
    }

    /* Skip UTF-8 BOM */
    char *start = raw;
    if ((unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF)
        start = raw + 3;

    int wlen = MultiByteToWideChar(CP_UTF8, 0, start, -1, NULL, 0);
    wchar_t *wbuf = (wchar_t *)malloc(wlen * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, start, -1, wbuf, wlen);
    free(raw);

    g_rawText = wbuf;
    g_filePath = path;
    free(wbuf);

    ParseMarkdown(g_rawText.c_str());
    g_scrollY = 0;

    /* Update title */
    wchar_t title[MAX_PATH + 32];
    const wchar_t *fname = wcsrchr(path, L'\\');
    if (!fname) fname = wcsrchr(path, L'/');
    fname = fname ? fname + 1 : path;
    swprintf(title, MAX_PATH + 32, L"%s - %s", fname, APP_TITLE);
    SetWindowTextW(g_hWnd, title);

    InvalidateRect(g_hMdView, NULL, TRUE);
    UpdateScrollInfo(g_hMdView);
}

/* ── Markdown Parser ───────────────────────────────────────── */

static std::wstring TrimLeft(const std::wstring &s) {
    size_t i = 0;
    while (i < s.size() && (s[i] == L' ' || s[i] == L'\t')) i++;
    return s.substr(i);
}

static void ParseMarkdown(const wchar_t *text) {
    g_lines.clear();

    std::wstring src(text);
    std::vector<std::wstring> rawLines;

    /* Split into lines */
    size_t pos = 0;
    while (pos < src.size()) {
        size_t eol = src.find(L'\n', pos);
        if (eol == std::wstring::npos) eol = src.size();
        std::wstring line = src.substr(pos, eol - pos);
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        rawLines.push_back(line);
        pos = eol + 1;
    }

    bool inCodeBlock = false;

    for (size_t i = 0; i < rawLines.size(); i++) {
        const std::wstring &line = rawLines[i];

        /* Fenced code block */
        if (line.size() >= 3 && line.substr(0, 3) == L"```") {
            if (!inCodeBlock) {
                inCodeBlock = true;
                /* Skip language tag */
                continue;
            } else {
                inCodeBlock = false;
                continue;
            }
        }

        if (inCodeBlock) {
            g_lines.push_back({ MdType::CodeBlock, line, 0 });
            continue;
        }

        /* Empty line */
        if (line.empty() || TrimLeft(line).empty()) {
            g_lines.push_back({ MdType::Empty, L"", 0 });
            continue;
        }

        /* Horizontal rule */
        std::wstring trimmed = TrimLeft(line);
        if (trimmed.size() >= 3) {
            bool isHr = true;
            wchar_t hrChar = trimmed[0];
            if (hrChar == L'-' || hrChar == L'*' || hrChar == L'_') {
                for (size_t c = 0; c < trimmed.size(); c++) {
                    if (trimmed[c] != hrChar && trimmed[c] != L' ') { isHr = false; break; }
                }
                int count = 0;
                for (size_t c = 0; c < trimmed.size(); c++) {
                    if (trimmed[c] == hrChar) count++;
                }
                if (isHr && count >= 3) {
                    g_lines.push_back({ MdType::HorizontalRule, L"", 0 });
                    continue;
                }
            }
        }

        /* Headings */
        if (line[0] == L'#') {
            int level = 0;
            while (level < (int)line.size() && line[level] == L'#') level++;
            if (level <= 4 && level < (int)line.size() && line[level] == L' ') {
                MdType t = MdType::Heading1;
                if (level == 2) t = MdType::Heading2;
                else if (level == 3) t = MdType::Heading3;
                else if (level >= 4) t = MdType::Heading4;
                g_lines.push_back({ t, line.substr(level + 1), 0 });
                continue;
            }
        }

        /* Block quote */
        if (trimmed[0] == L'>') {
            std::wstring content = trimmed.size() > 1 ? trimmed.substr(trimmed[1] == L' ' ? 2 : 1) : L"";
            g_lines.push_back({ MdType::BlockQuote, content, 0 });
            continue;
        }

        /* Bullet list */
        if ((trimmed[0] == L'-' || trimmed[0] == L'*' || trimmed[0] == L'+') &&
            trimmed.size() > 1 && trimmed[1] == L' ') {
            int indent = 0;
            for (size_t c = 0; c < line.size() && (line[c] == L' ' || line[c] == L'\t'); c++)
                indent++;
            g_lines.push_back({ MdType::BulletItem, trimmed.substr(2), indent / 2 });
            continue;
        }

        /* Numbered list */
        if (trimmed[0] >= L'0' && trimmed[0] <= L'9') {
            size_t dotPos = trimmed.find(L'.');
            if (dotPos != std::wstring::npos && dotPos < 4 && dotPos + 1 < trimmed.size() && trimmed[dotPos + 1] == L' ') {
                bool allDigits = true;
                for (size_t c = 0; c < dotPos; c++) {
                    if (trimmed[c] < L'0' || trimmed[c] > L'9') { allDigits = false; break; }
                }
                if (allDigits) {
                    int indent = 0;
                    for (size_t c = 0; c < line.size() && (line[c] == L' ' || line[c] == L'\t'); c++)
                        indent++;
                    std::wstring numStr = trimmed.substr(0, dotPos + 1);
                    g_lines.push_back({ MdType::NumberItem, numStr + L" " + trimmed.substr(dotPos + 2), indent / 2 });
                    continue;
                }
            }
        }

        /* Table row (contains |) */
        if (trimmed.find(L'|') != std::wstring::npos) {
            /* Check if it's a separator row */
            bool isSep = true;
            for (size_t c = 0; c < trimmed.size(); c++) {
                if (trimmed[c] != L'|' && trimmed[c] != L'-' && trimmed[c] != L':' && trimmed[c] != L' ')
                { isSep = false; break; }
            }
            if (!isSep) {
                g_lines.push_back({ MdType::TableRow, trimmed, 0 });
            }
            continue;
        }

        /* Regular paragraph */
        g_lines.push_back({ MdType::Paragraph, line, 0 });
    }

    /* Calculate total height estimate */
    g_totalHeight = 0;
    for (auto &ln : g_lines) {
        switch (ln.type) {
            case MdType::Heading1: g_totalHeight += 42; break;
            case MdType::Heading2: g_totalHeight += 34; break;
            case MdType::Heading3: g_totalHeight += 28; break;
            case MdType::Heading4: g_totalHeight += 24; break;
            case MdType::CodeBlock: g_totalHeight += 20; break;
            case MdType::HorizontalRule: g_totalHeight += 24; break;
            case MdType::Empty: g_totalHeight += 12; break;
            default: g_totalHeight += 22; break;
        }
    }
    g_totalHeight += 40; /* padding */
}

/* ── Inline text rendering (bold, italic, code, links) ─────── */

static void DrawInlineText(HDC hdc, const std::wstring &text, RECT &rc, COLORREF defaultColor) {
    int x = rc.left;
    int y = rc.top;
    int maxX = rc.right;

    SetTextColor(hdc, defaultColor);
    SetBkMode(hdc, TRANSPARENT);

    size_t i = 0;
    while (i < text.size()) {
        /* Inline code */
        if (text[i] == L'`') {
            size_t end = text.find(L'`', i + 1);
            if (end != std::wstring::npos) {
                std::wstring code = text.substr(i + 1, end - i - 1);
                HFONT oldFont = (HFONT)SelectObject(hdc, g_hFontMono);
                SetTextColor(hdc, CLR_CODE_TEXT);

                SIZE sz;
                GetTextExtentPoint32W(hdc, code.c_str(), (int)code.size(), &sz);

                /* Code background */
                RECT codeRc = { x, y, x + sz.cx + 6, y + sz.cy };
                HBRUSH br = CreateSolidBrush(CLR_CODE_BG);
                FillRect(hdc, &codeRc, br);
                DeleteObject(br);

                TextOutW(hdc, x + 3, y, code.c_str(), (int)code.size());
                x += sz.cx + 8;

                SelectObject(hdc, oldFont);
                SetTextColor(hdc, defaultColor);
                i = end + 1;
                continue;
            }
        }

        /* Bold **text** or __text__ */
        if (i + 1 < text.size() && ((text[i] == L'*' && text[i + 1] == L'*') ||
                                     (text[i] == L'_' && text[i + 1] == L'_'))) {
            wchar_t marker = text[i];
            size_t end = text.find(std::wstring(2, marker), i + 2);
            if (end != std::wstring::npos) {
                std::wstring bold = text.substr(i + 2, end - i - 2);
                HFONT oldFont = (HFONT)SelectObject(hdc, g_hFontBold);
                SIZE sz;
                GetTextExtentPoint32W(hdc, bold.c_str(), (int)bold.size(), &sz);
                TextOutW(hdc, x, y, bold.c_str(), (int)bold.size());
                x += sz.cx;
                SelectObject(hdc, oldFont);
                i = end + 2;
                continue;
            }
        }

        /* Link [text](url) */
        if (text[i] == L'[') {
            size_t closeBracket = text.find(L']', i + 1);
            if (closeBracket != std::wstring::npos && closeBracket + 1 < text.size() && text[closeBracket + 1] == L'(') {
                size_t closeParen = text.find(L')', closeBracket + 2);
                if (closeParen != std::wstring::npos) {
                    std::wstring linkText = text.substr(i + 1, closeBracket - i - 1);
                    SetTextColor(hdc, CLR_LINK);
                    SIZE sz;
                    GetTextExtentPoint32W(hdc, linkText.c_str(), (int)linkText.size(), &sz);
                    TextOutW(hdc, x, y, linkText.c_str(), (int)linkText.size());
                    x += sz.cx;
                    SetTextColor(hdc, defaultColor);
                    i = closeParen + 1;
                    continue;
                }
            }
        }

        /* Regular text - accumulate until next special char */
        size_t next = i;
        while (next < text.size() && text[next] != L'`' && text[next] != L'[' &&
               !(next + 1 < text.size() && text[next] == L'*' && text[next + 1] == L'*') &&
               !(next + 1 < text.size() && text[next] == L'_' && text[next + 1] == L'_')) {
            next++;
        }
        if (next > i) {
            std::wstring seg = text.substr(i, next - i);
            SIZE sz;
            GetTextExtentPoint32W(hdc, seg.c_str(), (int)seg.size(), &sz);
            TextOutW(hdc, x, y, seg.c_str(), (int)seg.size());
            x += sz.cx;
        }
        i = next;
        if (next == i) i++; /* avoid infinite loop on unmatched markers */
    }
}

/* ── Paint ─────────────────────────────────────────────────── */

static void PaintMdView(HWND hWnd, HDC hdc) {
    RECT rc;
    GetClientRect(hWnd, &rc);
    int W = rc.right;
    int H = rc.bottom;

    HDC memDC = CreateCompatibleDC(hdc);
    HBITMAP memBmp = CreateCompatibleBitmap(hdc, W, H);
    SelectObject(memDC, memBmp);
    SelectObject(memDC, g_hFontUI);

    /* Background */
    HBRUSH brBg = CreateSolidBrush(CLR_BG);
    FillRect(memDC, &rc, brBg);
    DeleteObject(brBg);

    SetBkMode(memDC, TRANSPARENT);

    if (g_lines.empty() && g_rawText.empty()) {
        SetTextColor(memDC, RGB(150, 150, 150));
        const wchar_t *hint = L"Drag a .md file here, or press Ctrl+O to open.";
        RECT tr = rc;
        tr.top = H / 2 - 20;
        DrawTextW(memDC, hint, -1, &tr, DT_CENTER | DT_WORDBREAK);
        goto blit;
    }

    /* Source view mode */
    if (g_showSource) {
        SelectObject(memDC, g_hFontMono);
        SetTextColor(memDC, CLR_TEXT);
        int y = 16 - g_scrollY;
        int margin = 20;

        /* Split raw text into lines and draw */
        size_t pos = 0;
        while (pos < g_rawText.size()) {
            size_t eol = g_rawText.find(L'\n', pos);
            if (eol == std::wstring::npos) eol = g_rawText.size();
            std::wstring line = g_rawText.substr(pos, eol - pos);
            if (!line.empty() && line.back() == L'\r') line.pop_back();

            if (y + 18 > 0 && y < H) {
                TextOutW(memDC, margin, y, line.c_str(), (int)line.size());
            }
            y += 18;
            pos = eol + 1;
        }
        goto blit;
    }

    /* Rendered view */
    {
        int y = 20 - g_scrollY;
        int margin = 32;
        int contentW = W - margin * 2;

        for (auto &ln : g_lines) {
            if (y > H) break;

            switch (ln.type) {
            case MdType::Heading1: {
                if (y + 42 > 0) {
                    SelectObject(memDC, g_hFontH1);
                    SetTextColor(memDC, CLR_H1);
                    RECT tr = { margin, y + 4, margin + contentW, y + 38 };
                    DrawTextW(memDC, ln.text.c_str(), -1, &tr, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
                    /* Underline */
                    HPEN pen = CreatePen(PS_SOLID, 2, CLR_H1);
                    HPEN old = (HPEN)SelectObject(memDC, pen);
                    MoveToEx(memDC, margin, y + 40, NULL);
                    LineTo(memDC, margin + contentW, y + 40);
                    SelectObject(memDC, old);
                    DeleteObject(pen);
                }
                y += 42;
                break;
            }
            case MdType::Heading2: {
                if (y + 34 > 0) {
                    SelectObject(memDC, g_hFontH2);
                    SetTextColor(memDC, CLR_H2);
                    RECT tr = { margin, y + 4, margin + contentW, y + 32 };
                    DrawTextW(memDC, ln.text.c_str(), -1, &tr, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
                }
                y += 34;
                break;
            }
            case MdType::Heading3:
            case MdType::Heading4: {
                int h = ln.type == MdType::Heading3 ? 28 : 24;
                if (y + h > 0) {
                    SelectObject(memDC, g_hFontH3);
                    SetTextColor(memDC, CLR_H3);
                    RECT tr = { margin, y + 2, margin + contentW, y + h - 2 };
                    DrawTextW(memDC, ln.text.c_str(), -1, &tr, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
                }
                y += h;
                break;
            }
            case MdType::CodeBlock: {
                if (y + 20 > 0) {
                    RECT cbr = { margin - 8, y, W - margin + 8, y + 20 };
                    HBRUSH cbBr = CreateSolidBrush(CLR_CODE_BG);
                    FillRect(memDC, &cbr, cbBr);
                    DeleteObject(cbBr);
                    SelectObject(memDC, g_hFontMono);
                    SetTextColor(memDC, CLR_CODE_TEXT);
                    TextOutW(memDC, margin, y + 2, ln.text.c_str(), (int)ln.text.size());
                }
                y += 20;
                break;
            }
            case MdType::BlockQuote: {
                if (y + 22 > 0) {
                    RECT qr = { margin - 4, y, W - margin, y + 22 };
                    HBRUSH qBr = CreateSolidBrush(CLR_QUOTE_BG);
                    FillRect(memDC, &qr, qBr);
                    DeleteObject(qBr);
                    /* Left bar */
                    HBRUSH barBr = CreateSolidBrush(CLR_QUOTE_BAR);
                    RECT barR = { margin - 4, y, margin, y + 22 };
                    FillRect(memDC, &barR, barBr);
                    DeleteObject(barBr);
                    SelectObject(memDC, g_hFontUI);
                    SetTextColor(memDC, RGB(100, 100, 120));
                    RECT tr = { margin + 8, y + 2, margin + contentW, y + 20 };
                    DrawInlineText(memDC, ln.text, tr, RGB(100, 100, 120));
                }
                y += 22;
                break;
            }
            case MdType::BulletItem: {
                if (y + 22 > 0) {
                    int indent = margin + ln.indent * 20;
                    SelectObject(memDC, g_hFontUI);
                    SetTextColor(memDC, CLR_BULLET);
                    TextOutW(memDC, indent, y + 2, L"\x2022", 1); /* bullet char */
                    RECT tr = { indent + 16, y + 2, margin + contentW, y + 20 };
                    DrawInlineText(memDC, ln.text, tr, CLR_TEXT);
                }
                y += 22;
                break;
            }
            case MdType::NumberItem: {
                if (y + 22 > 0) {
                    int indent = margin + ln.indent * 20;
                    SelectObject(memDC, g_hFontUI);
                    /* Find the number part */
                    size_t dotP = ln.text.find(L'.');
                    if (dotP != std::wstring::npos && dotP + 2 < ln.text.size()) {
                        std::wstring num = ln.text.substr(0, dotP + 1);
                        std::wstring content = ln.text.substr(dotP + 2);
                        SetTextColor(memDC, CLR_BULLET);
                        TextOutW(memDC, indent, y + 2, num.c_str(), (int)num.size());
                        SIZE sz;
                        GetTextExtentPoint32W(memDC, num.c_str(), (int)num.size(), &sz);
                        RECT tr = { indent + sz.cx + 4, y + 2, margin + contentW, y + 20 };
                        DrawInlineText(memDC, content, tr, CLR_TEXT);
                    } else {
                        RECT tr = { indent, y + 2, margin + contentW, y + 20 };
                        DrawInlineText(memDC, ln.text, tr, CLR_TEXT);
                    }
                }
                y += 22;
                break;
            }
            case MdType::HorizontalRule: {
                if (y + 24 > 0) {
                    HPEN pen = CreatePen(PS_SOLID, 1, CLR_HR);
                    HPEN old = (HPEN)SelectObject(memDC, pen);
                    MoveToEx(memDC, margin, y + 12, NULL);
                    LineTo(memDC, W - margin, y + 12);
                    SelectObject(memDC, old);
                    DeleteObject(pen);
                }
                y += 24;
                break;
            }
            case MdType::TableRow: {
                if (y + 22 > 0) {
                    SelectObject(memDC, g_hFontUI);
                    /* Draw table cells separated by | */
                    SetTextColor(memDC, CLR_TEXT);
                    std::wstring row = ln.text;
                    /* Remove leading/trailing | */
                    if (!row.empty() && row.front() == L'|') row = row.substr(1);
                    if (!row.empty() && row.back() == L'|') row.pop_back();

                    int cellX = margin;
                    int cellW = contentW / 4; /* rough cell width */
                    size_t cpos = 0;
                    while (cpos < row.size()) {
                        size_t pipePos = row.find(L'|', cpos);
                        if (pipePos == std::wstring::npos) pipePos = row.size();
                        std::wstring cell = row.substr(cpos, pipePos - cpos);
                        /* Trim */
                        while (!cell.empty() && cell.front() == L' ') cell.erase(cell.begin());
                        while (!cell.empty() && cell.back() == L' ') cell.pop_back();

                        RECT tr = { cellX, y + 2, cellX + cellW, y + 20 };
                        DrawTextW(memDC, cell.c_str(), -1, &tr, DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
                        cellX += cellW;
                        cpos = pipePos + 1;
                    }
                    /* Bottom border */
                    HPEN pen = CreatePen(PS_SOLID, 1, CLR_HR);
                    HPEN old = (HPEN)SelectObject(memDC, pen);
                    MoveToEx(memDC, margin, y + 21, NULL);
                    LineTo(memDC, W - margin, y + 21);
                    SelectObject(memDC, old);
                    DeleteObject(pen);
                }
                y += 22;
                break;
            }
            case MdType::Empty:
                y += 12;
                break;
            case MdType::Paragraph:
            default: {
                if (y + 22 > 0) {
                    SelectObject(memDC, g_hFontUI);
                    RECT tr = { margin, y + 2, margin + contentW, y + 20 };
                    DrawInlineText(memDC, ln.text, tr, CLR_TEXT);
                }
                y += 22;
                break;
            }
            }
        }
    }

blit:
    BitBlt(hdc, 0, 0, W, H, memDC, 0, 0, SRCCOPY);
    DeleteObject(memBmp);
    DeleteDC(memDC);
}

/* ── Scroll ────────────────────────────────────────────────── */

static void UpdateScrollInfo(HWND hWnd) {
    RECT rc;
    GetClientRect(hWnd, &rc);
    int pageH = rc.bottom - rc.top;

    SCROLLINFO si = { sizeof(si) };
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si.nMin = 0;
    si.nMax = g_totalHeight;
    si.nPage = pageH;
    si.nPos = g_scrollY;
    SetScrollInfo(hWnd, SB_VERT, &si, TRUE);
}

/* ── MdView window proc ───────────────────────────────────── */

static LRESULT CALLBACK MdViewProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        PaintMdView(hWnd, hdc);
        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_VSCROLL: {
        SCROLLINFO si = { sizeof(si), SIF_ALL };
        GetScrollInfo(hWnd, SB_VERT, &si);
        int oldPos = si.nPos;
        switch (LOWORD(wParam)) {
            case SB_LINEUP:    si.nPos -= 20; break;
            case SB_LINEDOWN:  si.nPos += 20; break;
            case SB_PAGEUP:    si.nPos -= si.nPage; break;
            case SB_PAGEDOWN:  si.nPos += si.nPage; break;
            case SB_THUMBTRACK: si.nPos = si.nTrackPos; break;
        }
        si.fMask = SIF_POS;
        SetScrollInfo(hWnd, SB_VERT, &si, TRUE);
        GetScrollInfo(hWnd, SB_VERT, &si);
        g_scrollY = si.nPos;
        if (si.nPos != oldPos) InvalidateRect(hWnd, NULL, FALSE);
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wParam);
        g_scrollY -= delta / 3;
        if (g_scrollY < 0) g_scrollY = 0;
        if (g_scrollY > g_totalHeight) g_scrollY = g_totalHeight;
        UpdateScrollInfo(hWnd);
        InvalidateRect(hWnd, NULL, FALSE);
        return 0;
    }
    case WM_SIZE:
        UpdateScrollInfo(hWnd);
        InvalidateRect(hWnd, NULL, TRUE);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* ── Open file dialog ──────────────────────────────────────── */

static void OpenFile(HWND hWnd) {
    wchar_t path[MAX_PATH] = { 0 };
    OPENFILENAMEW ofn = { sizeof(ofn) };
    ofn.hwndOwner = hWnd;
    ofn.lpstrFilter = L"Markdown Files\0*.md;*.markdown;*.txt\0All Files\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameW(&ofn)) {
        LoadFile(path);
    }
}

/* ── Layout ────────────────────────────────────────────────── */

static void LayoutControls() {
    RECT rc;
    GetClientRect(g_hWnd, &rc);
    MoveWindow(g_hMdView, 0, 0, rc.right, rc.bottom, TRUE);
}

/* ── Main window proc ──────────────────────────────────────── */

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
        case IDM_OPEN:
            OpenFile(hWnd);
            return 0;
        case IDM_RELOAD:
            if (!g_filePath.empty()) LoadFile(g_filePath.c_str());
            return 0;
        case IDM_TOGGLE_SRC:
            g_showSource = !g_showSource;
            g_scrollY = 0;
            if (g_showSource) {
                /* Recalculate total height for source view */
                int lineCount = 1;
                for (auto ch : g_rawText) { if (ch == L'\n') lineCount++; }
                g_totalHeight = lineCount * 18 + 40;
            } else {
                ParseMarkdown(g_rawText.c_str());
            }
            UpdateScrollInfo(g_hMdView);
            InvalidateRect(g_hMdView, NULL, TRUE);
            return 0;
        case IDM_EXIT:
            DestroyWindow(hWnd);
            return 0;
        }
        break;

    case WM_KEYDOWN:
        if (wParam == 'O' && (GetKeyState(VK_CONTROL) & 0x8000)) {
            OpenFile(hWnd);
            return 0;
        }
        if (wParam == 'R' && (GetKeyState(VK_CONTROL) & 0x8000)) {
            if (!g_filePath.empty()) LoadFile(g_filePath.c_str());
            return 0;
        }
        if (wParam == 'U' && (GetKeyState(VK_CONTROL) & 0x8000)) {
            SendMessageW(hWnd, WM_COMMAND, IDM_TOGGLE_SRC, 0);
            return 0;
        }
        break;

    case WM_DROPFILES: {
        HDROP hDrop = (HDROP)wParam;
        wchar_t path[MAX_PATH];
        DragQueryFileW(hDrop, 0, path, MAX_PATH);
        DragFinish(hDrop);
        LoadFile(path);
        return 0;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lParam;
        mmi->ptMinTrackSize.x = 400;
        mmi->ptMinTrackSize.y = 300;
        return 0;
    }

    case WM_DESTROY:
        if (g_hFontUI) DeleteObject(g_hFontUI);
        if (g_hFontMono) DeleteObject(g_hFontMono);
        if (g_hFontH1) DeleteObject(g_hFontH1);
        if (g_hFontH2) DeleteObject(g_hFontH2);
        if (g_hFontH3) DeleteObject(g_hFontH3);
        if (g_hFontBold) DeleteObject(g_hFontBold);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* ── Entry point ───────────────────────────────────────────── */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmdLine, int cmdShow) {
    (void)hPrev;
    g_hInst = hInst;

    InitCommonControls();

    /* Fonts */
    g_hFontUI = CreateFontW(-15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_hFontMono = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");
    g_hFontH1 = CreateFontW(-26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_hFontH2 = CreateFontW(-21, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_hFontH3 = CreateFontW(-17, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_hFontBold = CreateFontW(-15, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

    /* Register MdView class */
    WNDCLASSEXW wcMd = { sizeof(wcMd) };
    wcMd.lpfnWndProc = MdViewProc;
    wcMd.hInstance = hInst;
    wcMd.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wcMd.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcMd.lpszClassName = L"MdViewClass";
    wcMd.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wcMd);

    /* Register main class */
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"MDviewerClass";
    wc.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wc);

    /* Menu */
    HMENU hMenu = CreateMenu();
    HMENU hFile = CreatePopupMenu();
    AppendMenuW(hFile, MF_STRING, IDM_OPEN, L"&Open\tCtrl+O");
    AppendMenuW(hFile, MF_STRING, IDM_RELOAD, L"&Reload\tCtrl+R");
    AppendMenuW(hFile, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hFile, MF_STRING, IDM_TOGGLE_SRC, L"Toggle &Source\tCtrl+U");
    AppendMenuW(hFile, MF_SEPARATOR, 0, NULL);
    AppendMenuW(hFile, MF_STRING, IDM_EXIT, L"E&xit");
    AppendMenuW(hMenu, MF_POPUP, (UINT_PTR)hFile, L"&File");

    /* Create window */
    g_hWnd = CreateWindowExW(WS_EX_ACCEPTFILES, L"MDviewerClass", APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 900, 700,
        NULL, hMenu, hInst, NULL);

    /* MdView child */
    g_hMdView = CreateWindowExW(0, L"MdViewClass", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL,
        0, 0, 100, 100, g_hWnd, (HMENU)(UINT_PTR)IDC_MDVIEW, hInst, NULL);

    /* Handle command-line argument (open file) */
    if (cmdLine && cmdLine[0]) {
        wchar_t path[MAX_PATH];
        /* Remove quotes if present */
        if (cmdLine[0] == L'"') {
            wcsncpy(path, cmdLine + 1, MAX_PATH - 1);
            wchar_t *q = wcschr(path, L'"');
            if (q) *q = L'\0';
        } else {
            wcsncpy(path, cmdLine, MAX_PATH - 1);
            path[MAX_PATH - 1] = L'\0';
            /* Trim trailing spaces */
            size_t len = wcslen(path);
            while (len > 0 && path[len - 1] == L' ') path[--len] = L'\0';
        }
        if (PathFileExistsW(path)) {
            LoadFile(path);
        }
    }

    LayoutControls();
    ShowWindow(g_hWnd, cmdShow);
    UpdateWindow(g_hWnd);

    /* Accelerator for keyboard shortcuts (forward WM_KEYDOWN to main window) */
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        /* Forward keyboard to main window for shortcuts */
        if (msg.message == WM_KEYDOWN && msg.hwnd == g_hMdView) {
            SendMessageW(g_hWnd, WM_KEYDOWN, msg.wParam, msg.lParam);
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
