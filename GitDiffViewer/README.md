# Git Diff Viewer

A Windows native side-by-side `git diff` viewer built with C and Win32 API.

## Features

- **Side-by-side view** -- left (red, deletions) vs right (green, additions)
- **Drag-and-drop** -- drag `.diff` / `.patch` files directly onto the window
- **Paste and parse** -- paste `git diff` output and click Parse diff
- **Multi-file support** -- handles diffs with multiple files
- **Hunk headers** -- `@@ ... @@` shown with line numbers
- **Alignment padding** -- grey rows when add/delete counts differ
- **Load example** -- built-in sample diff to preview the UI
- **Double-buffered painting** -- flicker-free rendering
- **Embedded icon and version info** -- via `.rc` resource file

## File Structure

| File | Description |
|------|-------------|
| `main.c` | Win32 GUI application source |
| `GitDiffViewer.rc` | Resource script (icon + version info) |
| `GitDiffViewer.ico` | Application icon |
| `build.bat` | One-click build script (auto-detects VS) |
| `CMakeLists.txt` | CMake build configuration |

## Quick Start

1. Double-click `build.bat` to compile
2. Run `GitDiffViewer.exe`
3. Paste a `git diff` output and click **Parse diff**, or drag a `.diff` file onto the window

## Build Requirements

- Windows 10/11
- Visual Studio 2019 or 2022 (Build Tools or any edition)
- No external dependencies -- pure Win32 API

## Manual Build

```bat
cl /W3 /O2 /D_CRT_SECURE_NO_WARNINGS main.c GitDiffViewer.res /Fe:GitDiffViewer.exe /link user32.lib gdi32.lib shell32.lib comctl32.lib ole32.lib
```

## How It Works

1. User pastes unified diff text or drags a file onto the window
2. Parser splits text into lines and identifies file headers, hunk headers, context, additions, and deletions
3. Deletions and additions are paired side-by-side; shorter runs get grey padding lines
4. Custom `DiffViewClass` window renders both columns with line numbers using double-buffered GDI painting
5. Mouse wheel and scrollbar provide vertical scrolling

## License

MIT
