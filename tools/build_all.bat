@echo off
setlocal
set "ROOT=C:\Users\15963\.agnes\temporary\2026-11-23\20261123_1\work\project"
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

echo [0/4] Stop any running pry instance (DLLs must be unlocked)
taskkill /f /im pry.exe >nul 2>&1
timeout /t 1 /nobreak >nul

echo [1/4] Rust engine
pushd "%ROOT%\crates"
cargo build --release
if errorlevel 1 (echo RUST BUILD FAILED & popd & exit /b 1)
popd

echo [2/4] C bridge DLL (MSVC)
pushd "%ROOT%"
call build_bridge.bat
if errorlevel 1 (echo C BRIDGE BUILD FAILED & popd & exit /b 1)
popd

echo [3/4] Go client
pushd "%ROOT%"
call build_go.bat
if errorlevel 1 (echo GO BUILD FAILED & popd & exit /b 1)
popd

echo [4/4] Runtime layout
copy /y "%ROOT%\build\pry_bridge.dll" "%ROOT%\bin\pry_bridge.dll" >nul
if errorlevel 1 (echo COPY PRY_BRIDGE.DLL FAILED (file locked?) & exit /b 1)
copy /y "%ROOT%\crates\target\release\pry_ffi.dll" "%ROOT%\bin\pry_ffi.dll" >nul
if errorlevel 1 (echo COPY PRY_FFI.DLL FAILED (file locked?) & exit /b 1)
fc /b "%ROOT%\build\pry_bridge.dll" "%ROOT%\bin\pry_bridge.dll" >nul
if errorlevel 1 (echo BRIDGE DLL MISMATCH & exit /b 1)
fc /b "%ROOT%\crates\target\release\pry_ffi.dll" "%ROOT%\bin\pry_ffi.dll" >nul
if errorlevel 1 (echo FFI DLL MISMATCH & exit /b 1)
if not exist "%ROOT%\bin\pry.exe" (echo NO PRY.EXE & exit /b 1)
echo BUILD ALL OK: %ROOT%\bin
endlocal
