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

:: vcpkg paths for zlib
set "VCPKG_INC=C:\vcpkg\installed\x64-windows-static\include"
set "VCPKG_LIB=C:\vcpkg\installed\x64-windows-static\lib"

:: Create build output directory
if not exist "build" mkdir build

echo.
echo === Compiling library sources ===
cl /c /W3 /O2 /EHsc /D_CRT_SECURE_NO_WARNINGS /I include /I "%VCPKG_INC%" /Fo:build\ src\kwarp_crypto.cpp src\kwarp_util.cpp src\kwarp_format.cpp src\kwarp_batch.cpp src\kwarp_compress.cpp src\kwarp_enhance.cpp
if %errorlevel% neq 0 (
    echo ERROR: Library compilation failed
    pause
    exit /b 1
)

echo.
echo === Creating kwarp.lib ===
lib /nologo /OUT:build\kwarp.lib build\kwarp_crypto.obj build\kwarp_util.obj build\kwarp_format.obj build\kwarp_batch.obj build\kwarp_compress.obj build\kwarp_enhance.obj
if %errorlevel% neq 0 (
    echo ERROR: lib.exe failed
    pause
    exit /b 1
)

echo.
echo === Compiling resource ===
rc /nologo res\KWarp.rc
if %errorlevel% neq 0 (
    echo ERROR: rc.exe failed
    pause
    exit /b 1
)
move /Y res\KWarp.res build\KWarp.res >nul 2>&1

echo.
echo === Building KWarp.exe (GUI) ===
cl /W3 /O2 /EHsc /D_CRT_SECURE_NO_WARNINGS /I include /I "%VCPKG_INC%" /Fo:build\kwarp_gui.obj src\kwarp_gui.cpp build\kwarp.lib build\KWarp.res /Fe:KWarp.exe /link /LIBPATH:"%VCPKG_LIB%" user32.lib gdi32.lib shell32.lib comctl32.lib comdlg32.lib shlwapi.lib bcrypt.lib ole32.lib zs.lib
if %errorlevel% neq 0 (
    echo ERROR: GUI build failed
    pause
    exit /b 1
)

echo.
echo === Building KWarp-cli.exe (Console) ===
cl /W3 /O2 /EHsc /D_CRT_SECURE_NO_WARNINGS /I include /I "%VCPKG_INC%" /Fo:build\kwarp_cli.obj src\kwarp_cli.cpp build\kwarp.lib /Fe:KWarp-cli.exe /link /LIBPATH:"%VCPKG_LIB%" bcrypt.lib shlwapi.lib shell32.lib zs.lib
if %errorlevel% neq 0 (
    echo ERROR: CLI build failed
    pause
    exit /b 1
)

echo.
echo === Build complete ===
echo   KWarp.exe      (GUI)
echo   KWarp-cli.exe  (Console)
echo   build\kwarp.lib (Library)

:: Cleanup stray obj files from root
del *.obj 2>nul

:: Only pause if run interactively (not from CI/agent)
if "%KWARP_NOPAUSE%"=="" if "%CI%"=="" (
    echo.
    pause
)
