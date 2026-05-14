# Copilot Instructions for KVH

## Encoding
- All source files (.c, .cpp, .h, .hpp, .py, .ps1, .bat, .rc) must be ASCII-only.
- No non-ASCII in comments, strings, or identifiers — MSVC C4819 fires on CJK codepages.
- Replace typographic characters with ASCII: `—` → `--`, `→` → `->`, `…` → `...`, curly quotes → straight quotes.
- Section separators: `/* -- Section Name -- */` not Unicode box-drawing.

## C/C++ Conventions (MSVC / Win32)
- Use `#ifndef` guards for common defines (`_CRT_SECURE_NO_WARNINGS`, `UNICODE`, `_UNICODE`).
- Use `W`-suffixed Win32 APIs exclusively — never mix A/W.
- Double-buffer all custom painting (`CreateCompatibleDC` + `BitBlt`).
- Check `INVALID_HANDLE_VALUE` after `CreateFile`, check `malloc` at system boundaries.
- Pair every allocation with its matching free (`malloc`/`free`, `CreateObject`/`DeleteObject`).

## Build Environment
- Compiler: MSVC 2019 BuildTools (cl.exe x64), vcvars64.bat
- vcpkg: `C:\vcpkg`, zlib as `zs.lib` (x64-windows-static)
- Build command: `build.bat` (set `$env:KWARP_NOPAUSE = "1"` to suppress pause)
- Stress tests: `.\test\run_stress_tests.ps1`
- Cross tests: `.\test\run_cross_tests.ps1`

## PowerShell Test Scripts
- Never use inline `if` to initialize arrays — use `$arr = @()` then conditionally `+=`.
- Use comma-prefix `,$(...)` for nested arrays to prevent PowerShell flattening.
