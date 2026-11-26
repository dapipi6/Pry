@echo off
setlocal
set "ROOT=C:\Users\15963\.agnes\temporary\2026-11-23\20261123_1\work\project"
set "GOROOT=D:\go\go"
set "GOPATH=D:\gotool\gopath"
set "GOMODCACHE=D:\gotool\mod"
set "GOCACHE=D:\gotool\cache"
set "CGO_ENABLED=0"
set "PATH=%GOROOT%\bin;C:\Windows\system32;C:\Windows"

if not exist "D:\gotool\cache" mkdir "D:\gotool\cache"
if not exist "D:\gotool\gopath" mkdir "D:\gotool\gopath"
if not exist "D:\gotool\mod" mkdir "D:\gotool\mod"

echo GOCACHE=%GOCACHE%
cd /d "%ROOT%\go-client"
go build -o "..\bin\pry.exe" .\cmd\pry
if exist "%ROOT%\bin\pry.exe~" del /q "%ROOT%\bin\pry.exe~" 2>nul
if exist "%ROOT%\bin\pry.exe" (
  echo GO BUILD OK: %ROOT%\bin\pry.exe
) else (
  echo GO BUILD FAILED
  exit /b 1
)
endlocal
