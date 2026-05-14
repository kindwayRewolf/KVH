@echo off
cd /d "%~dp0"

:: Find Visual Studio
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
rc /nologo MDviewer.rc
if %errorlevel% neq 0 (
    echo ERROR: rc.exe failed
    pause
    exit /b 1
)

echo === Building MDviewer.exe ===
cl /W3 /O2 /EHsc /D_CRT_SECURE_NO_WARNINGS main.cpp MDviewer.res /Fe:MDviewer.exe /link user32.lib gdi32.lib shell32.lib comctl32.lib comdlg32.lib shlwapi.lib ole32.lib
if %errorlevel%==0 (
    echo.
    echo Build OK: MDviewer.exe
    del MDviewer.obj MDviewer.res 2>nul
) else (
    echo.
    echo Build FAILED.
)
pause
