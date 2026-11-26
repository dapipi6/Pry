@echo off
setlocal
set "ROOT=C:\Users\15963\.agnes\temporary\2026-11-23\20261123_1\work\project"
set "VS=D:\VS2026\VC\Auxiliary\Build\vcvars64.bat"
set "BUILD=%ROOT%\build"
set "FFI=%ROOT%\crates\target\release\pry_ffi.dll.lib"

if not exist "%BUILD%" mkdir "%BUILD%"
call "%VS%" >nul

pushd "%ROOT%"
cl /nologo /W3 /O2 /LD /MD ^
  /I c-bridge ^
  c-bridge\bridge.c ^
  /Fe"%BUILD%\pry_bridge.dll" ^
  /Fo"%BUILD%\\" ^
  /link "%FFI%" ^
    /SUBSYSTEM:CONSOLE
popd

if exist "%BUILD%\pry_bridge.dll" (
  echo BUILD OK: %BUILD%\pry_bridge.dll
) else (
  echo BUILD FAILED
  exit /b 1
)
endlocal
