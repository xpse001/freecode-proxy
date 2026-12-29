@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"

rem ---- 选择运行引擎：优先 Go 版 exe（无需 Node），其次 node + mjs ----
set "ENGINE="
if exist "%~dp0dist\freecode-proxy.exe" (
  set "ENGINE=exe"
) else if exist "%~dp0node\freecode-proxy.mjs" (
  set "ENGINE=node"
)

if not defined ENGINE (
  echo [错误] 找不到 dist\freecode-proxy.exe 或 node\freecode-proxy.mjs。
  pause
  exit /b 1
)

if /I "%ENGINE%"=="node" (
  where node >nul 2>nul
  if errorlevel 1 (
    echo [错误] 未找到 node，请先安装 Node.js 并确保它在 PATH 中。
    pause
    exit /b 1
  )
)

rem ---- 判断运行模式：默认直连（不依赖 freecode）；--relay / --direct=false / FREECODE_PROXY_DIRECT=0 为中继模式 ----
set "RELAY_MODE="
if /I "%ENGINE%"=="node" set "RELAY_MODE=1"
if "%FREECODE_PROXY_DIRECT%"=="0" set "RELAY_MODE=1"
echo %* | findstr /I /C:"--relay" >nul && set "RELAY_MODE=1"
echo %* | findstr /I /C:"--direct=false" >nul && set "RELAY_MODE=1"
if not defined RELAY_MODE goto proxy_start

rem ---- 中继模式：定位 freecode 桌面端可执行文件 ----
set "FREECODE_EXE="
if exist "%LOCALAPPDATA%\Programs\freecode\freecode.exe" set "FREECODE_EXE=%LOCALAPPDATA%\Programs\freecode\freecode.exe"
if not defined FREECODE_EXE if exist "%ProgramFiles%\freecode\freecode.exe" set "FREECODE_EXE=%ProgramFiles%\freecode\freecode.exe"
if not defined FREECODE_EXE if exist "%ProgramFiles(x86)%\freecode\freecode.exe" set "FREECODE_EXE=%ProgramFiles(x86)%\freecode\freecode.exe"

rem ---- 检查 freecode 本机中继是否已就绪 ----
call :relay_ready
if not errorlevel 1 goto relay_ok

echo [检查] 未检测到 freecode 本机中继。

tasklist /FI "IMAGENAME eq freecode.exe" 2>nul | findstr /I "freecode.exe" >nul
if not errorlevel 1 (
  echo [检查] freecode 进程已存在，等待中继就绪 ...
) else (
  if not defined FREECODE_EXE (
    echo [警告] 未找到 freecode.exe，请手动启动 freecode 桌面端并登录。
    goto proxy_start
  )
  echo [启动] %FREECODE_EXE%
  start "" "%FREECODE_EXE%"
  echo [等待] 等待 freecode 中继就绪（最多 90 秒）...
)

set "TRIES=0"
:wait_relay
call :relay_ready
if not errorlevel 1 goto relay_ok
set /a TRIES+=1
if %TRIES% GEQ 45 (
  echo [警告] 等待中继超时。freecode 可能仍在登录或初始化。
  echo [警告] 先启动代理；之后代理会自动重读配置，无需重启。
  goto proxy_start
)
ping -n 3 127.0.0.1 >nul
goto wait_relay

:relay_ok
echo [检查] freecode 中继已就绪。
goto proxy_start

:proxy_start
echo.
if /I "%ENGINE%"=="exe" (
  echo 启动 freecode-proxy.exe ...
) else (
  echo 启动 freecode-proxy.mjs ^(node^) ...
)
if defined RELAY_MODE echo 提示: 中继模式下代理运行期间请保持 freecode 桌面端不要退出。
if not defined RELAY_MODE echo 提示: 默认直连模式不依赖 freecode 桌面端；需要中继模式请加 --relay。
echo.

if /I "%ENGINE%"=="exe" (
  "%~dp0dist\freecode-proxy.exe" %*
) else (
  node "%~dp0node\freecode-proxy.mjs" %*
)
set "code=%ERRORLEVEL%"

if %code% GTR 0 (
  echo.
  echo [退出] 代理异常退出，退出码 %code%
  pause
)

exit /b %code%

rem ---- 子过程: 探测 freecode 中继是否可连接 (exit /b 0 就绪, 1 未就绪) ----
:relay_ready
powershell -NoProfile -ExecutionPolicy Bypass -Command "$p=$env:FREECODE_PROXY_CONFIG; if(-not $p){ if($env:FREECODE_HOME){ $p=Join-Path $env:FREECODE_HOME 'config\opencode\opencode.json' } else { $p=Join-Path $HOME '.freecode\native\desktop\config\opencode\opencode.json' } }; if(-not (Test-Path -LiteralPath $p)){ exit 1 }; try { $c=Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } catch { exit 1 }; $b=$c.providers.freecode.settings.baseURL; if(-not $b){ exit 1 }; try { $u=[uri]$b; $cl=New-Object Net.Sockets.TcpClient; $ar=$cl.BeginConnect($u.Host,$u.Port,$null,$null); if(-not $ar.AsyncWaitHandle.WaitOne(1500)){ exit 1 }; $cl.EndConnect($ar); $cl.Close(); exit 0 } catch { exit 1 }"
exit /b %ERRORLEVEL%
