@echo off
setlocal
cd /d "%~dp0"

echo ========================================
echo       SMOT Release Builder
echo ========================================

where g++ >nul 2>&1
if errorlevel 1 goto failed

where windres >nul 2>&1
if errorlevel 1 goto failed

if not exist dist mkdir dist
if not exist build mkdir build

echo [1/3] Compiling resources...

windres -I gui -i gui/smot.rc -O coff -o build/smot_release_res.o
if errorlevel 1 goto failed

echo [2/3] Building standalone executable...

g++ -std=c++17 -O2 -Wall -Wextra ^
    -DUNICODE -D_UNICODE ^
    -municode -mwindows ^
    -finput-charset=UTF-8 ^
    gui/main.cpp build/smot_release_res.o ^
    -o dist/SMOT.exe ^
    -static ^
    -lbcrypt -lws2_32 -pthread ^
    -lcomdlg32 -lgdi32 -luser32 ^
    -lole32 -luuid

if errorlevel 1 goto failed

echo [3/3] Checking dependencies...

objdump -p dist/SMOT.exe | findstr /C:"DLL Name:"

echo.
echo ========================================
echo Build successful!
echo Output: dist\SMOT.exe
echo ========================================

pause
exit /b 0

:failed
echo.
echo [ERROR] Release build failed.
pause
exit /b 1