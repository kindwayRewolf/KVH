# Git Diff Viewer

Windows 原生左右對照 `git diff` 檢視器，以 C 語言搭配 Win32 API 建置。

## 功能特色

- **左右對照** -- 左側紅色顯示刪除，右側綠色顯示新增
- **拖放檔案** -- 直接將 `.diff` / `.patch` 檔拖入視窗
- **貼上解析** -- 貼上 `git diff` 輸出後按 Parse diff 即可檢視
- **多檔案支援** -- 支援包含多個檔案的 diff
- **Hunk 標頭** -- 顯示 `@@ ... @@` 及對應行號
- **對齊補位** -- 新增/刪除行數不同時以灰色空白行補齊
- **載入範例** -- 內建範例 diff 可預覽介面效果
- **雙緩衝繪製** -- 無閃爍渲染
- **內嵌圖示與版本資訊** -- 透過 `.rc` 資源檔

## 檔案結構

| 檔案 | 說明 |
|------|------|
| `main.c` | Win32 GUI 應用程式原始碼 |
| `GitDiffViewer.rc` | 資源腳本 (圖示 + 版本資訊) |
| `GitDiffViewer.ico` | 應用程式圖示 |
| `build.bat` | 一鍵建置腳本 (自動偵測 VS) |
| `CMakeLists.txt` | CMake 建置設定 |

## 快速開始

1. 雙擊 `build.bat` 編譯
2. 執行 `GitDiffViewer.exe`
3. 貼上 `git diff` 輸出後按 **Parse diff**，或將 `.diff` 檔拖入視窗

## 建置需求

- Windows 10/11
- Visual Studio 2019 或 2022 (Build Tools 或任何版本)
- 無外部相依 -- 純 Win32 API

## 手動建置

```bat
cl /W3 /O2 /D_CRT_SECURE_NO_WARNINGS main.c GitDiffViewer.res /Fe:GitDiffViewer.exe /link user32.lib gdi32.lib shell32.lib comctl32.lib ole32.lib
```

## 運作原理

1. 使用者貼上 unified diff 文字或拖入檔案
2. 解析器將文字分行，辨識檔案標頭、hunk 標頭、上下文、新增及刪除行
3. 刪除與新增行左右配對；較短的一方以灰色空白行補齊
4. 自訂 `DiffViewClass` 視窗以雙緩衝 GDI 繪製兩欄內容及行號
5. 滑鼠滾輪與捲軸提供垂直捲動

## 授權

MIT
