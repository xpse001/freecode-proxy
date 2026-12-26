@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0.."

rem ---- 定位 Go 工具链：优先 PATH，其次默认安装目录 ----
set "GO="
where go >nul 2>nul
if not errorlevel 1 set "GO=go"
if not defined GO if exist "C:\Program Files\Go\bin\go.exe" set "GO=C:\Program Files\Go\bin\go.exe"
if not defined GO (
  echo [错误] 未找到 go，请安装 Go 工具链并加入 PATH。
  exit /b 1
)

rem ---- 版本号：第一个参数 > git describe > v1.0.0 ----
set "VERSION=%~1"
if not defined VERSION (
  for /f "delims=" %%v in ('git describe --tags --always --dirty 2^>nul') do set "VERSION=%%v"
)
if not defined VERSION set "VERSION=v1.0.0"

if not exist "dist" mkdir "dist"

echo [构建] freecode-proxy %VERSION% -^> dist\freecode-proxy.exe
"%GO%" build -trimpath -ldflags "-s -w -X main.version=%VERSION%" -o "dist\freecode-proxy.exe" ./cmd/freecode-proxy
if errorlevel 1 (
  echo [错误] 构建失败。
  exit /b 1
)
echo [完成] dist\freecode-proxy.exe
exit /b 0
