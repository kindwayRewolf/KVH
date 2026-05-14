/*
 * Git Diff Viewer - Windows GUI Application
 * Side-by-side diff viewer with drag-and-drop support.
 * Paste or drag a git diff file to view changes.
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
#include <commctrl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")

/* ── Constants ─────────────────────────────────────────────── */

#define APP_TITLE       L"Git Diff Viewer"
#define IDC_TEXTAREA    1001
#define IDC_BTN_PARSE   1002
#define IDC_BTN_EXAMPLE 1003
#define IDC_DIFFVIEW    1004

#define MAX_DIFF_SIZE   (4 * 1024 * 1024)  /* 4 MB */
#define MAX_LINES       65536
#define MAX_LINE_LEN    1024

/* ── Diff line types ───────────────────────────────────────── */

typedef enum {
    LINE_CONTEXT,
    LINE_ADD,
    LINE_DEL,
    LINE_HUNK,
    LINE_FILEHEADER,
    LINE_EMPTY_PAD   /* padding line for alignment */
} LineType;

typedef struct {
    char text[MAX_LINE_LEN];
    LineType type;
    int lineNo;  /* original line number, -1 for padding */
} DiffLine;

typedef struct {
    DiffLine *leftLines;
    DiffLine *rightLines;
    int count;
    char fileHeader[MAX_LINE_LEN];
} DiffHunk;

/* ── File section ──────────────────────────────────────────── */

typedef struct {
    char headerA[MAX_LINE_LEN];  /* --- a/file */
    char headerB[MAX_LINE_LEN];  /* +++ b/file */
    DiffLine *left;
    DiffLine *right;
    int lineCount;
    int capacity;
} DiffFile;

/* ── Globals ───────────────────────────────────────────────── */

static HINSTANCE g_hInst;
static HWND g_hWnd;
static HWND g_hTextArea;
static HWND g_hBtnParse;
static HWND g_hBtnExample;
static HWND g_hDiffView;
static HFONT g_hFont;
static HFONT g_hFontMono;

static DiffFile *g_files = NULL;
static int g_fileCount = 0;

/* Scroll state */
static int g_scrollY = 0;
static int g_scrollX = 0;
static int g_totalLines = 0;
static int g_lineHeight = 18;
static int g_charWidth = 8;
static BOOL g_showInput = TRUE;

/* Colors */
#define CLR_BG_ADD      RGB(220, 255, 220)
#define CLR_BG_DEL      RGB(255, 220, 220)
#define CLR_BG_HUNK     RGB(230, 230, 250)
#define CLR_BG_FILEHDR  RGB(240, 240, 240)
#define CLR_BG_PAD      RGB(245, 245, 245)
#define CLR_TEXT_ADD     RGB(0, 128, 0)
#define CLR_TEXT_DEL     RGB(180, 0, 0)
#define CLR_TEXT_HUNK    RGB(100, 100, 180)
#define CLR_TEXT_NORMAL  RGB(30, 30, 30)
#define CLR_LINENO       RGB(150, 150, 150)
#define CLR_SEPARATOR    RGB(200, 200, 200)

/* ── Forward declarations ──────────────────────────────────── */

static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
static LRESULT CALLBACK DiffViewProc(HWND, UINT, WPARAM, LPARAM);
static void ParseDiff(const char *text);
static void FreeDiff(void);
static void LoadExample(void);
static void LayoutControls(void);
static void PaintDiffView(HWND hWnd, HDC hdc);
static void UpdateScrollInfo(HWND hWnd);
static char *ReadFileContent(const wchar_t *path);

/* ── Diff file helpers ─────────────────────────────────────── */

static void DiffFileInit(DiffFile *f) {
    memset(f, 0, sizeof(*f));
    f->capacity = 256;
    f->left = (DiffLine *)calloc(f->capacity, sizeof(DiffLine));
    f->right = (DiffLine *)calloc(f->capacity, sizeof(DiffLine));
    f->lineCount = 0;
}

static void DiffFileGrow(DiffFile *f) {
    if (f->lineCount >= f->capacity) {
        f->capacity *= 2;
        f->left = (DiffLine *)realloc(f->left, f->capacity * sizeof(DiffLine));
        f->right = (DiffLine *)realloc(f->right, f->capacity * sizeof(DiffLine));
    }
}

static void DiffFileAddPair(DiffFile *f, const char *leftText, LineType leftType, int leftNo,
                             const char *rightText, LineType rightType, int rightNo) {
    DiffFileGrow(f);
    int i = f->lineCount;
    strncpy(f->left[i].text, leftText ? leftText : "", MAX_LINE_LEN - 1);
    f->left[i].type = leftType;
    f->left[i].lineNo = leftNo;
    strncpy(f->right[i].text, rightText ? rightText : "", MAX_LINE_LEN - 1);
    f->right[i].type = rightType;
    f->right[i].lineNo = rightNo;
    f->lineCount++;
}

static void DiffFileFree(DiffFile *f) {
    free(f->left);
    free(f->right);
    f->left = f->right = NULL;
    f->lineCount = f->capacity = 0;
}

/* ── Parse unified diff ───────────────────────────────────── */

static void FreeDiff(void) {
    if (g_files) {
        for (int i = 0; i < g_fileCount; i++)
            DiffFileFree(&g_files[i]);
        free(g_files);
        g_files = NULL;
    }
    g_fileCount = 0;
    g_totalLines = 0;
}

static void ParseDiff(const char *text) {
    FreeDiff();

    /* Split into lines */
    char **lines = (char **)malloc(MAX_LINES * sizeof(char *));
    int nlines = 0;
    const char *p = text;
    while (*p && nlines < MAX_LINES) {
        const char *eol = strchr(p, '\n');
        int len;
        if (eol) {
            len = (int)(eol - p);
            if (len > 0 && p[len - 1] == '\r') len--;
        } else {
            len = (int)strlen(p);
        }
        if (len >= MAX_LINE_LEN) len = MAX_LINE_LEN - 1;
        lines[nlines] = (char *)malloc(len + 1);
        memcpy(lines[nlines], p, len);
        lines[nlines][len] = '\0';
        nlines++;
        if (!eol) break;
        p = eol + 1;
    }

    /* Count files (diff --git lines) */
    int fileCap = 8;
    g_files = (DiffFile *)malloc(fileCap * sizeof(DiffFile));
    g_fileCount = 0;

    int curFile = -1;

    /* Temp buffers for collecting del/add runs */
    char *delBuf[MAX_LINES / 2];
    char *addBuf[MAX_LINES / 2];
    int delCount = 0, addCount = 0;
    int leftNo = 0, rightNo = 0;

    #define FLUSH_CHANGES() do { \
        if (curFile >= 0 && (delCount > 0 || addCount > 0)) { \
            int maxC = delCount > addCount ? delCount : addCount; \
            for (int _k = 0; _k < maxC; _k++) { \
                const char *lt = _k < delCount ? delBuf[_k] : ""; \
                LineType ltp = _k < delCount ? LINE_DEL : LINE_EMPTY_PAD; \
                int lno = _k < delCount ? (leftNo - delCount + _k) : -1; \
                const char *rt = _k < addCount ? addBuf[_k] : ""; \
                LineType rtp = _k < addCount ? LINE_ADD : LINE_EMPTY_PAD; \
                int rno = _k < addCount ? (rightNo - addCount + _k) : -1; \
                DiffFileAddPair(&g_files[curFile], lt, ltp, lno, rt, rtp, rno); \
            } \
            delCount = addCount = 0; \
        } \
    } while(0)

    for (int i = 0; i < nlines; i++) {
        const char *line = lines[i];

        /* diff --git header */
        if (strncmp(line, "diff --git ", 11) == 0) {
            FLUSH_CHANGES();
            if (g_fileCount >= fileCap) {
                fileCap *= 2;
                g_files = (DiffFile *)realloc(g_files, fileCap * sizeof(DiffFile));
            }
            curFile = g_fileCount++;
            DiffFileInit(&g_files[curFile]);
            /* Add file header line */
            DiffFileAddPair(&g_files[curFile], line, LINE_FILEHEADER, -1,
                            line, LINE_FILEHEADER, -1);
            continue;
        }

        /* --- and +++ headers */
        if (strncmp(line, "--- ", 4) == 0) {
            if (curFile >= 0)
                strncpy(g_files[curFile].headerA, line, MAX_LINE_LEN - 1);
            continue;
        }
        if (strncmp(line, "+++ ", 4) == 0) {
            if (curFile >= 0)
                strncpy(g_files[curFile].headerB, line, MAX_LINE_LEN - 1);
            continue;
        }

        /* Skip index/mode lines */
        if (strncmp(line, "index ", 6) == 0 ||
            strncmp(line, "old mode", 8) == 0 ||
            strncmp(line, "new mode", 8) == 0 ||
            strncmp(line, "new file", 8) == 0 ||
            strncmp(line, "deleted file", 12) == 0 ||
            strncmp(line, "similarity", 10) == 0 ||
            strncmp(line, "rename ", 7) == 0 ||
            strncmp(line, "copy ", 5) == 0) {
            continue;
        }

        /* @@ hunk header */
        if (strncmp(line, "@@", 2) == 0) {
            FLUSH_CHANGES();
            if (curFile < 0) continue;
            /* Parse line numbers: @@ -a,b +c,d @@ */
            const char *hp = line + 2;
            while (*hp == ' ') hp++;
            if (*hp == '-') hp++;
            leftNo = atoi(hp);
            const char *pp = strchr(hp, '+');
            if (pp) rightNo = atoi(pp + 1);
            DiffFileAddPair(&g_files[curFile], line, LINE_HUNK, -1,
                            line, LINE_HUNK, -1);
            continue;
        }

        if (curFile < 0) continue;

        /* Context line */
        if (line[0] == ' ' || line[0] == '\0') {
            FLUSH_CHANGES();
            const char *content = line[0] == ' ' ? line + 1 : "";
            DiffFileAddPair(&g_files[curFile], content, LINE_CONTEXT, leftNo,
                            content, LINE_CONTEXT, rightNo);
            leftNo++;
            rightNo++;
            continue;
        }

        /* Deletion */
        if (line[0] == '-') {
            delBuf[delCount++] = (char *)(line + 1);
            leftNo++;
            continue;
        }

        /* Addition */
        if (line[0] == '+') {
            addBuf[addCount++] = (char *)(line + 1);
            rightNo++;
            continue;
        }

        /* \\ No newline at end of file */
        if (line[0] == '\\') continue;
    }
    FLUSH_CHANGES();
    #undef FLUSH_CHANGES

    /* Compute total lines for scroll */
    g_totalLines = 0;
    for (int i = 0; i < g_fileCount; i++) {
        g_totalLines += g_files[i].lineCount + 1; /* +1 for file separator */
    }

    /* Free temp lines */
    for (int i = 0; i < nlines; i++) free(lines[i]);
    free(lines);

    g_scrollY = 0;
    g_scrollX = 0;
}

/* ── Example diff ──────────────────────────────────────────── */

static const char *g_exampleDiff =
    "diff --git a/src/main.c b/src/main.c\n"
    "index 1234567..abcdefg 100644\n"
    "--- a/src/main.c\n"
    "+++ b/src/main.c\n"
    "@@ -10,8 +10,9 @@ #include <stdio.h>\n"
    " int main(int argc, char *argv[]) {\n"
    "-    printf(\"Hello World\\n\");\n"
    "-    return 0;\n"
    "+    printf(\"Hello, Git Diff Viewer!\\n\");\n"
    "+    printf(\"Side-by-side view\\n\");\n"
    "+    return EXIT_SUCCESS;\n"
    " }\n"
    " \n"
    " void helper(void) {\n"
    "@@ -25,4 +26,6 @@ void helper(void) {\n"
    "     int x = 1;\n"
    "-    int y = 2;\n"
    "+    int y = 20;\n"
    "+    int z = 30;\n"
    "     return;\n"
    " }\n"
    "diff --git a/include/util.h b/include/util.h\n"
    "index 2222222..3333333 100644\n"
    "--- a/include/util.h\n"
    "+++ b/include/util.h\n"
    "@@ -1,5 +1,6 @@\n"
    " #ifndef UTIL_H\n"
    " #define UTIL_H\n"
    " \n"
    "+#include <stdlib.h>\n"
    " void helper(void);\n"
    " \n"
    " #endif\n";

static void LoadExample(void) {
    /* Set text area to example */
    int wlen = MultiByteToWideChar(CP_UTF8, 0, g_exampleDiff, -1, NULL, 0);
    wchar_t *wbuf = (wchar_t *)malloc(wlen * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, g_exampleDiff, -1, wbuf, wlen);
    SetWindowTextW(g_hTextArea, wbuf);
    free(wbuf);
    ParseDiff(g_exampleDiff);
    g_showInput = FALSE;
    LayoutControls();
    InvalidateRect(g_hDiffView, NULL, TRUE);
    UpdateScrollInfo(g_hDiffView);
}

/* ── Read file (for drag-drop) ─────────────────────────────── */

static char *ReadFileContent(const wchar_t *path) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return NULL;
    DWORD sz = GetFileSize(hf, NULL);
    if (sz == INVALID_FILE_SIZE || sz > MAX_DIFF_SIZE) {
        CloseHandle(hf);
        return NULL;
    }
    char *buf = (char *)malloc(sz + 1);
    DWORD rd;
    ReadFile(hf, buf, sz, &rd, NULL);
    buf[rd] = '\0';
    CloseHandle(hf);
    return buf;
}

/* ── Paint the diff view ───────────────────────────────────── */

static void PaintDiffView(HWND hWnd, HDC hdc) {
    RECT rc;
    GetClientRect(hWnd, &rc);
    int W = rc.right - rc.left;
    int H = rc.bottom - rc.top;

    /* Double buffer */
    HDC memDC = CreateCompatibleDC(hdc);
    HBITMAP memBmp = CreateCompatibleBitmap(hdc, W, H);
    SelectObject(memDC, memBmp);
    SelectObject(memDC, g_hFontMono);

    /* Background */
    HBRUSH brBg = CreateSolidBrush(RGB(255, 255, 255));
    FillRect(memDC, &rc, brBg);
    DeleteObject(brBg);

    if (g_fileCount == 0) {
        /* Show hint */
        SetTextColor(memDC, RGB(120, 120, 120));
        SetBkMode(memDC, TRANSPARENT);
        const wchar_t *hint = L"Paste a git diff above and click Parse diff, or drag a .diff/.patch file here.";
        RECT tr = rc;
        tr.top = H / 2 - 20;
        DrawTextW(memDC, hint, -1, &tr, DT_CENTER | DT_WORDBREAK);
        goto done;
    }

    int lineNoWidth = g_charWidth * 5;
    int halfW = (W - 3) / 2;  /* 3px separator */
    int leftX = 0;
    int rightX = halfW + 3;

    int y = -g_scrollY * g_lineHeight;
    int visTop = 0;
    int visBot = H;

    for (int fi = 0; fi < g_fileCount; fi++) {
        DiffFile *df = &g_files[fi];

        for (int li = 0; li < df->lineCount; li++) {
            if (y + g_lineHeight < visTop) { y += g_lineHeight; continue; }
            if (y > visBot) goto done;

            DiffLine *lL = &df->left[li];
            DiffLine *lR = &df->right[li];

            /* Draw left side */
            RECT rL = { leftX, y, leftX + halfW, y + g_lineHeight };
            RECT rR = { rightX, y, rightX + halfW, y + g_lineHeight };

            COLORREF bgL, bgR, fgL, fgR;

            switch (lL->type) {
                case LINE_DEL:        bgL = CLR_BG_DEL; fgL = CLR_TEXT_DEL; break;
                case LINE_HUNK:       bgL = CLR_BG_HUNK; fgL = CLR_TEXT_HUNK; break;
                case LINE_FILEHEADER: bgL = CLR_BG_FILEHDR; fgL = CLR_TEXT_NORMAL; break;
                case LINE_EMPTY_PAD:  bgL = CLR_BG_PAD; fgL = CLR_LINENO; break;
                default:              bgL = RGB(255,255,255); fgL = CLR_TEXT_NORMAL; break;
            }
            switch (lR->type) {
                case LINE_ADD:        bgR = CLR_BG_ADD; fgR = CLR_TEXT_ADD; break;
                case LINE_HUNK:       bgR = CLR_BG_HUNK; fgR = CLR_TEXT_HUNK; break;
                case LINE_FILEHEADER: bgR = CLR_BG_FILEHDR; fgR = CLR_TEXT_NORMAL; break;
                case LINE_EMPTY_PAD:  bgR = CLR_BG_PAD; fgR = CLR_LINENO; break;
                default:              bgR = RGB(255,255,255); fgR = CLR_TEXT_NORMAL; break;
            }

            /* Fill backgrounds */
            HBRUSH brL = CreateSolidBrush(bgL);
            HBRUSH brR = CreateSolidBrush(bgR);
            FillRect(memDC, &rL, brL);
            FillRect(memDC, &rR, brR);
            DeleteObject(brL);
            DeleteObject(brR);

            SetBkMode(memDC, TRANSPARENT);

            /* Line numbers */
            if (lL->lineNo > 0) {
                wchar_t lnBuf[16];
                swprintf(lnBuf, 16, L"%4d", lL->lineNo);
                SetTextColor(memDC, CLR_LINENO);
                RECT lnR = { leftX + 2 - g_scrollX * g_charWidth, y, leftX + lineNoWidth, y + g_lineHeight };
                DrawTextW(memDC, lnBuf, -1, &lnR, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            }
            if (lR->lineNo > 0) {
                wchar_t lnBuf[16];
                swprintf(lnBuf, 16, L"%4d", lR->lineNo);
                SetTextColor(memDC, CLR_LINENO);
                RECT lnR = { rightX + 2 - g_scrollX * g_charWidth, y, rightX + lineNoWidth, y + g_lineHeight };
                DrawTextW(memDC, lnBuf, -1, &lnR, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            }

            /* Text content */
            int textOffL = leftX + lineNoWidth + 4 - g_scrollX * g_charWidth;
            int textOffR = rightX + lineNoWidth + 4 - g_scrollX * g_charWidth;

            /* Convert to wide */
            wchar_t wLine[MAX_LINE_LEN];

            SetTextColor(memDC, fgL);
            MultiByteToWideChar(CP_UTF8, 0, lL->text, -1, wLine, MAX_LINE_LEN);
            RECT tL = { textOffL, y, leftX + halfW, y + g_lineHeight };
            DrawTextW(memDC, wLine, -1, &tL, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            SetTextColor(memDC, fgR);
            MultiByteToWideChar(CP_UTF8, 0, lR->text, -1, wLine, MAX_LINE_LEN);
            RECT tR = { textOffR, y, rightX + halfW, y + g_lineHeight };
            DrawTextW(memDC, wLine, -1, &tR, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);

            y += g_lineHeight;
        }

        /* File separator */
        if (fi < g_fileCount - 1) {
            HPEN pen = CreatePen(PS_SOLID, 2, CLR_SEPARATOR);
            SelectObject(memDC, pen);
            MoveToEx(memDC, 0, y + g_lineHeight / 2, NULL);
            LineTo(memDC, W, y + g_lineHeight / 2);
            DeleteObject(pen);
            y += g_lineHeight;
        }
    }

    /* Center separator line */
    {
        HPEN pen = CreatePen(PS_SOLID, 1, CLR_SEPARATOR);
        HPEN oldPen = (HPEN)SelectObject(memDC, pen);
        int sepX = (W - 3) / 2 + 1;
        MoveToEx(memDC, sepX, 0, NULL);
        LineTo(memDC, sepX, H);
        SelectObject(memDC, oldPen);
        DeleteObject(pen);
    }

done:
    BitBlt(hdc, 0, 0, W, H, memDC, 0, 0, SRCCOPY);
    DeleteObject(memBmp);
    DeleteDC(memDC);
}

/* ── Scroll info ───────────────────────────────────────────── */

static void UpdateScrollInfo(HWND hWnd) {
    RECT rc;
    GetClientRect(hWnd, &rc);
    int pageLines = (rc.bottom - rc.top) / g_lineHeight;

    SCROLLINFO si = { sizeof(si) };
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si.nMin = 0;
    si.nMax = g_totalLines;
    si.nPage = pageLines;
    si.nPos = g_scrollY;
    SetScrollInfo(hWnd, SB_VERT, &si, TRUE);
}

/* ── DiffView subclass proc ────────────────────────────────── */

static LRESULT CALLBACK DiffViewProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hWnd, &ps);
        PaintDiffView(hWnd, hdc);
        EndPaint(hWnd, &ps);
        return 0;
    }
    case WM_VSCROLL: {
        SCROLLINFO si = { sizeof(si), SIF_ALL };
        GetScrollInfo(hWnd, SB_VERT, &si);
        int oldPos = si.nPos;
        switch (LOWORD(wParam)) {
            case SB_LINEUP:    si.nPos--; break;
            case SB_LINEDOWN:  si.nPos++; break;
            case SB_PAGEUP:    si.nPos -= si.nPage; break;
            case SB_PAGEDOWN:  si.nPos += si.nPage; break;
            case SB_THUMBTRACK: si.nPos = si.nTrackPos; break;
        }
        si.fMask = SIF_POS;
        SetScrollInfo(hWnd, SB_VERT, &si, TRUE);
        GetScrollInfo(hWnd, SB_VERT, &si);
        g_scrollY = si.nPos;
        if (si.nPos != oldPos) {
            InvalidateRect(hWnd, NULL, FALSE);
        }
        return 0;
    }
    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wParam);
        g_scrollY -= delta / 40;
        if (g_scrollY < 0) g_scrollY = 0;
        if (g_scrollY > g_totalLines) g_scrollY = g_totalLines;
        UpdateScrollInfo(hWnd);
        InvalidateRect(hWnd, NULL, FALSE);
        return 0;
    }
    case WM_SIZE:
        UpdateScrollInfo(hWnd);
        InvalidateRect(hWnd, NULL, TRUE);
        return 0;
    case WM_ERASEBKGND:
        return 1;  /* prevent flicker */
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* ── Layout ────────────────────────────────────────────────── */

static void LayoutControls(void) {
    RECT rc;
    GetClientRect(g_hWnd, &rc);
    int W = rc.right;
    int H = rc.bottom;
    int inputH = g_showInput ? 180 : 0;
    int btnH = 32;
    int topY = 4;

    if (g_showInput) {
        MoveWindow(g_hTextArea, 10, topY, W - 20, inputH - 10, TRUE);
        ShowWindow(g_hTextArea, SW_SHOW);
        topY += inputH;
        MoveWindow(g_hBtnParse, 10, topY, 100, btnH, TRUE);
        MoveWindow(g_hBtnExample, 120, topY, 120, btnH, TRUE);
        ShowWindow(g_hBtnParse, SW_SHOW);
        ShowWindow(g_hBtnExample, SW_SHOW);
        topY += btnH + 6;
    } else {
        ShowWindow(g_hTextArea, SW_HIDE);
        /* Show a small "Show input" button */
        MoveWindow(g_hBtnParse, 10, topY, 100, btnH - 4, TRUE);
        MoveWindow(g_hBtnExample, 120, topY, 120, btnH - 4, TRUE);
        ShowWindow(g_hBtnParse, SW_SHOW);
        ShowWindow(g_hBtnExample, SW_SHOW);
        topY += btnH + 2;
    }

    MoveWindow(g_hDiffView, 0, topY, W, H - topY, TRUE);
}

/* ── Main window proc ─────────────────────────────────────── */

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
        case IDC_BTN_PARSE: {
            if (!g_showInput) {
                /* Toggle input visibility */
                g_showInput = TRUE;
                LayoutControls();
                return 0;
            }
            int len = GetWindowTextLengthW(g_hTextArea);
            if (len == 0) return 0;
            wchar_t *wbuf = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
            GetWindowTextW(g_hTextArea, wbuf, len + 1);
            int mbLen = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, NULL, 0, NULL, NULL);
            char *mbuf = (char *)malloc(mbLen);
            WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, mbuf, mbLen, NULL, NULL);
            free(wbuf);
            ParseDiff(mbuf);
            free(mbuf);
            if (g_fileCount > 0) {
                g_showInput = FALSE;
                LayoutControls();
            }
            InvalidateRect(g_hDiffView, NULL, TRUE);
            UpdateScrollInfo(g_hDiffView);
            return 0;
        }
        case IDC_BTN_EXAMPLE:
            LoadExample();
            return 0;
        }
        break;

    case WM_DROPFILES: {
        HDROP hDrop = (HDROP)wParam;
        wchar_t path[MAX_PATH];
        DragQueryFileW(hDrop, 0, path, MAX_PATH);
        DragFinish(hDrop);
        char *content = ReadFileContent(path);
        if (content) {
            /* Set textarea */
            int wlen = MultiByteToWideChar(CP_UTF8, 0, content, -1, NULL, 0);
            wchar_t *wbuf = (wchar_t *)malloc(wlen * sizeof(wchar_t));
            MultiByteToWideChar(CP_UTF8, 0, content, -1, wbuf, wlen);
            SetWindowTextW(g_hTextArea, wbuf);
            free(wbuf);
            ParseDiff(content);
            free(content);
            if (g_fileCount > 0) {
                g_showInput = FALSE;
                LayoutControls();
            }
            InvalidateRect(g_hDiffView, NULL, TRUE);
            UpdateScrollInfo(g_hDiffView);
        } else {
            MessageBoxW(hWnd, L"Failed to read file or file too large (max 4 MB).",
                        APP_TITLE, MB_ICONERROR);
        }
        return 0;
    }

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lParam;
        mmi->ptMinTrackSize.x = 600;
        mmi->ptMinTrackSize.y = 400;
        return 0;
    }

    case WM_DESTROY:
        FreeDiff();
        if (g_hFont) DeleteObject(g_hFont);
        if (g_hFontMono) DeleteObject(g_hFontMono);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

/* ── Entry point ───────────────────────────────────────────── */

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR cmdLine, int cmdShow) {
    (void)hPrev; (void)cmdLine;
    g_hInst = hInst;

    InitCommonControls();

    /* Fonts */
    g_hFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_hFontMono = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, FIXED_PITCH, L"Consolas");

    /* Measure char width */
    {
        HDC hdc = GetDC(NULL);
        SelectObject(hdc, g_hFontMono);
        TEXTMETRICW tm;
        GetTextMetricsW(hdc, &tm);
        g_charWidth = tm.tmAveCharWidth;
        g_lineHeight = tm.tmHeight + 2;
        ReleaseDC(NULL, hdc);
    }

    /* Register diff view class */
    WNDCLASSEXW wcDiff = { sizeof(wcDiff) };
    wcDiff.lpfnWndProc = DiffViewProc;
    wcDiff.hInstance = hInst;
    wcDiff.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wcDiff.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wcDiff.lpszClassName = L"DiffViewClass";
    wcDiff.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wcDiff);

    /* Register main window class */
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"GitDiffViewerClass";
    wc.style = CS_HREDRAW | CS_VREDRAW;
    RegisterClassExW(&wc);

    g_hWnd = CreateWindowExW(WS_EX_ACCEPTFILES, L"GitDiffViewerClass", APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1100, 700,
        NULL, NULL, hInst, NULL);

    /* Text area */
    g_hTextArea = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN,
        0, 0, 100, 100, g_hWnd, (HMENU)(UINT_PTR)IDC_TEXTAREA, hInst, NULL);
    SendMessageW(g_hTextArea, WM_SETFONT, (WPARAM)g_hFontMono, TRUE);
    /* Set placeholder-like cue banner */
    SendMessageW(g_hTextArea, EM_SETCUEBANNER, FALSE,
        (LPARAM)L"Paste git diff output here (e.g. output of `git diff HEAD` or `git diff branch1 branch2`)...");

    /* Buttons */
    g_hBtnParse = CreateWindowExW(0, L"BUTTON", L"Parse diff",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 100, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_PARSE, hInst, NULL);
    SendMessageW(g_hBtnParse, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    g_hBtnExample = CreateWindowExW(0, L"BUTTON", L"Load example",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        0, 0, 120, 30, g_hWnd, (HMENU)(UINT_PTR)IDC_BTN_EXAMPLE, hInst, NULL);
    SendMessageW(g_hBtnExample, WM_SETFONT, (WPARAM)g_hFont, TRUE);

    /* Diff view */
    g_hDiffView = CreateWindowExW(0, L"DiffViewClass", L"",
        WS_CHILD | WS_VISIBLE | WS_VSCROLL,
        0, 0, 100, 100, g_hWnd, (HMENU)(UINT_PTR)IDC_DIFFVIEW, hInst, NULL);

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
