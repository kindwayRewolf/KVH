@echo off
cd /d "%~dp0"

:: Find Visual Studio Build Tools
set "VCVARS="
if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
)
if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat"
)
if exist "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
)
if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
)

if "%VCVARS%"=="" (
    echo ERROR: Visual Studio not found.
    pause
    exit /b 1
)

echo === Setting up MSVC environment ===
call "%VCVARS%" >nul 2>&1

echo === Compiling resource ===
rc /nologo GitDiffViewer.rc
if %errorlevel% neq 0 (
    echo ERROR: rc.exe failed
    pause
    exit /b 1
)

echo === Building GitDiffViewer.exe ===
cl /W3 /O2 /D_CRT_SECURE_NO_WARNINGS main.c GitDiffViewer.res /Fe:GitDiffViewer.exe /link user32.lib gdi32.lib shell32.lib comctl32.lib ole32.lib
if %errorlevel%==0 (
    echo.
    echo Build OK: GitDiffViewer.exe
    del GitDiffViewer.obj GitDiffViewer.res 2>nul
) else (
    echo.
    echo Build FAILED.
)
pause
