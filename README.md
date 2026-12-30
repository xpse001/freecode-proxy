# freecode-proxy 接入说明 【本项目不再推荐使用,后续不再更新 https://github.com/xpse001/freecode-proxy/issues/1 】

> [!IMPORTANT]
> **这个项目是干什么的**
>
> freecode-proxy 是一个**本机 HTTP 代理**：把 **Anthropic Messages API** 请求转发到 freecode 桌面端的本机中继，让任何支持 Anthropic 协议的工具（Claude Code、Cline、Roo Code、Cherry Studio、Anthropic SDK 等）都能复用 freecode 桌面端已登录账号的模型额度。
>
> **有什么用**
> - **统一入口**：把 freecode 的模型能力变成标准 Anthropic API 端点 `http://127.0.0.1:8787`，客户端只要把 base URL 指过来、API Key 随便填一个非空值即可接入。
> - **免 API Key**：代理自身不持有凭证，每次请求都从 freecode 的本地配置读取中继地址与 `relayKey`，自动注入 `Authorization: Bearer <relayKey>`。
> - **开箱即用的兼容处理**：模型名归一化（未知模型自动降级到默认模型）、会话 ID 自动派生（同一段对话归到同一会话）、base64 图片自动上传改写为 URL、配置热重读（freecode 重启换端口不用重启代理）。
> - **直连模式（默认）**：不依赖 freecode 桌面端进程，解密复用 freecode 的 `session.json` 登录凭据（或 `--own-login` 用独立凭据文件），自己完成 DPoP 签名、机器指纹与令牌刷新，直接调用 `https://api.freecode.sh`。Go 版推理请求按桌面引擎线格式发送（`opencode` User-Agent、`x-freecode-resumable` / `x-freecode-inference-progress`、gzip + `freecode_attempt` 封装），并把上游 NDJSON 进度包络还原为 Anthropic JSON / SSE。需要走 freecode 桌面端中继时加 `--relay`（或 `--direct=false` / `FREECODE_PROXY_DIRECT=0`）。
> - **仅限本机使用**：默认只监听 `127.0.0.1`，不校验入站 API Key，**不要暴露到公网**。

```
直连模式（默认）:
你的 Agent / SDK  ──►  http://127.0.0.1:8787  ──►  https://api.freecode.sh  ──►  模型
                    dist/freecode-proxy.exe       解密 session.json 凭据 + DPoP 签名
                                                  不需要 freecode 桌面端在运行

中继模式（--relay）:
你的 Agent / SDK  ──►  http://127.0.0.1:8787  ──►  freecode 本机中继 (/v1)  ──►  模型
                    dist/freecode-proxy.exe       从 freecode 配置自动读取
                  （或 node/freecode-proxy.mjs）  baseURL + relayKey
```

## 目录内容

| 路径 | 作用 |
| --- | --- |
| `dist/freecode-proxy.exe` | 代理本体（Go 编译的单文件可执行程序，**推荐**，无需任何运行时；构建产物，不入库） |
| `cmd/freecode-proxy/` | Go 入口：参数解析、依赖装配、监听与优雅退出 |
| `httpclient/` | 公共 HTTP 请求工具（`Client` / `New` / `NewRequest` / `Do`），模块顶层包，可被外部项目 import |
| `internal/config/` | 配置路径、读取、mtime 缓存、本机中继校验 |
| `internal/model/` | 内置模型清单、模型名归一化 |
| `internal/conversation/` | 会话 ID 派生与首次出现时间存储 |
| `internal/media/` | base64 图片上传与改写（`Uploader` 接口：中继与直连两种实现） |
| `internal/direct/` | 直连模式：凭据解密（DPAPI + OSCrypt v10）、DPoP 签名、机器指纹、令牌刷新、API 客户端、引擎可恢复推理编码/进度包络解码（`resume.go`）、设备证明网络交换（`attest.go`、`tpm_adapter.go`） |
| `internal/tpm/` | TPM 2.0 设备证明核心：Windows TBS 直连传输、EK 选择、AK 创建、credential activation（Go 直接构造 TPM 命令） |
| `internal/proxy/` | HTTP 处理器、路由与入站响应工具 |
| `node/freecode-proxy.mjs` | 同功能的 Node.js 实现（零依赖，需要 Node），作为参考实现保留 |
| `node/freecode-direct.mjs` | 直连模式的 Node.js 实现（含 `serve` 模式与 `--own-login` 设备码登录），Go 版直连的参考实现 |
| `start-freecode-proxy.cmd` | Windows 启动脚本，自动拉起 freecode 后再启动代理（优先用 exe） |
| `scripts/build.cmd` | Go 版构建脚本：编译到 `dist/freecode-proxy.exe` 并注入版本号 |
| `go.mod` | Go 模块定义（`module freecode-proxy`），零第三方依赖 |
| `.gitignore` | 忽略 `dist/`、`.idea/`、`.screenshots/` |
| `README.md` | 本说明 |

Go 版保留了与 Node 参考实现一致的路由、模型映射、会话 ID、图片改写、配置热重读与日志格式。**引擎可恢复推理协议与 TPM 设备证明只在 Go 版实现**；直连新版上游请使用 Go 版可执行文件。

## 前置条件

1. Go 版：无需任何运行时，直接运行 `dist/freecode-proxy.exe`。
2. Node 版：Node.js ≥ 18（实测 v24.13.0），`node` 在 PATH 中。
3. 直连模式（默认）：本机存在 freecode 的登录凭据（`%USERPROFILE%\.freecode\native\desktop\session.json`，即 freecode 登录过一次即可），**不需要** freecode 桌面端在运行，也**不需要** TPM 就能通过推理门禁。可选的设备覆盖证明（`--attest`）需要 Windows 10/11、TPM 2.0（已在系统固件中启用）以及可访问的 TPM 基座服务（TBS）。
4. 中继模式（`--relay`）：freecode 桌面端已安装并完成登录（未登录时中继不会就绪）。 https://freecode.sh

## 快速开始

最简单：双击 `dist\freecode-proxy.exe`（或 `start-freecode-proxy.cmd`，会先确保 freecode 已起来）。

命令行方式：

```bat
rem 默认直连模式：不依赖 freecode 桌面端，直接调用 api.freecode.sh
dist\freecode-proxy.exe
dist\freecode-proxy.exe --port 9000 --model freecode/muse-ember
dist\freecode-proxy.exe --debug
dist\freecode-proxy.exe --attest=false
dist\freecode-proxy.exe --own-login

rem 中继模式：转发到 freecode 桌面端的本机中继（需 freecode 正在运行）
dist\freecode-proxy.exe --relay
dist\freecode-proxy.exe --direct=false

rem 或者用启动脚本（默认直连；加 --relay 时自动拉起 freecode 并等待中继就绪）
start-freecode-proxy.cmd --port 9000
start-freecode-proxy.cmd --relay --port 9000
```

直连模式说明（默认开启，无需加 `--direct`）：

- 默认复用 freecode 的 `session.json`：用 Windows DPAPI 解出 Electron 的 `os_crypt` 密钥，再解密 `v10` 密文得到 `refreshToken` 与 DPoP 私钥；访问令牌过期时自动用 refresh token 换新令牌，轮换后的 refresh token 会重新加密写回 `session.json`（格式与 freecode 桌面端一致，桌面端仍可正常读取）。
- `--own-login` 改用独立凭据文件 `%USERPROFILE%\.freecode-direct\credentials.json`（由 `node node\freecode-direct.mjs login --own-login` 通过设备码登录生成），不读写 freecode 的 `session.json`。
- 机器身份头（`x-freecode-machine-identity`）按与 freecode 相同的算法在本机采集生成（MachineGuid、主板/BIOS/CPU 信息、MAC、主机名等），`--debug` 会打印 `quality` 与组件名（不含凭据）。
- **引擎可恢复推理（推理必需，始终开启）**：`Messages` 给请求体加 `freecode_attempt:{id,protocol:2,created_at_ms}` 并以 gzip level 1 压缩，携带 `user-agent: opencode/latest/2.5.1/cli`、`x-freecode-resumable: 1`、`x-freecode-inference-progress: 1`、`x-freecode-resume-id/protocol/created-at`、`accept-encoding: identity`。上游返回 `application/vnd.freecode.inference-progress` 时，`resume.go` 逐行解析 `{"queued":...}` / `{"fallback":...}` / `{"status":N,"headers":[...]}` 记录，丢弃进度记录，把终态状态、响应头和其后的原始 JSON 或 SSE 字节流交给客户端。`desktop_client_required` 检查的是这套桌面引擎线格式，不是 TPM 证明。
- 设备覆盖证明（Windows，可选，默认开启轮询）：启动约 5 秒后以及之后每 10 分钟调用 `POST /v1/alpha/device-attestation/poll`。当服务端返回 `checkId` 时，Go 代码经 `tbs.dll` 直接向 TPM 2.0 发送命令：读取/创建 EK，创建受限 ECDSA P-256 AK，把 `{kind:"tpm2", ekCertChain, akPublic}` 发给 `challenge`，在 TPM 内执行 `StartAuthSession → PolicySecret(ENDORSEMENT) → ActivateCredential` 解出 32 字节秘密，再提交给 `verify`。失败时按协议向 `result` 上报 `failure` / `unavailable`。私钥和 AK auth 值不出 TPM；`--debug` 日志只显示证书链级数与算法名。该实验接口在官方 rc.2045 桌面端与代理上实测均常返回 `checkId:null`；它与推理的 `403 desktop_client_required` 无关，`--attest=false` 不影响正常推理。
- 直连模式下 `/v1/models` 与默认模型来自 `GET /api/workspace/funded-models`（60 秒缓存），图片改写走 `HEAD/PUT /api/workspace/native-model-media`。
- 直连模式仅支持读取已有凭据，不包含设备码登录流程；需要重新登录时用 Node 版 `node node\freecode-direct.mjs login --own-login`。
- 切回中继模式：`--relay`、`--direct=false` 或环境变量 `FREECODE_PROXY_DIRECT=0`。

启动脚本的流程：

1. 选择运行引擎：有 `dist\freecode-proxy.exe` 就用它，否则回退到 `node node\freecode-proxy.mjs`（此时才检查 `node` 是否可用）；
2. 判断运行模式：默认直连，直接跳到第 4 步；参数含 `--relay` / `--direct=false`、环境变量 `FREECODE_PROXY_DIRECT=0` 或使用 node 引擎时进入中继模式；
3. 中继模式：探测 freecode 本机中继（读取配置里的 `baseURL` 端口并尝试 TCP 连接），未就绪时：
   - 若 `freecode.exe` 未运行 → 从 `%LOCALAPPDATA%\Programs\freecode\`、`%ProgramFiles%\freecode\` 依次查找并启动；
   - 每 2 秒重试一次，最多等待 90 秒；
4. 启动代理（`dist\freecode-proxy.exe` 或 `node node\freecode-proxy.mjs`），把多余参数原样透传。

### 从源码重新编译 Go 版

```bat
scripts\build.cmd
```

脚本会定位 Go 工具链（PATH 或 `C:\Program Files\Go\bin`）、把产物输出到 `dist\freecode-proxy.exe`，并注入版本号（优先取第一个参数，否则 `git describe --tags --always --dirty`，再否则 `v1.0.0`）。查看版本：`dist\freecode-proxy.exe --version`。

也可以手动编译：

```bat
go build -trimpath -ldflags "-s -w" -o dist\freecode-proxy.exe ./cmd/freecode-proxy
```

产物约 7.7MB，仅依赖 Go 标准库。交叉编译示例：`GOOS=linux GOARCH=amd64 go build -o dist/freecode-proxy ./cmd/freecode-proxy`

### 运行测试

```bat
go test ./...
```

各包测试：`internal/config`（配置加载与热重读）、`internal/model`（模型归一化）、`internal/conversation`（会话 ID）、`internal/media`（图片改写）、`internal/direct`（DPoP 签名、凭据加解密、机器指纹、令牌刷新与 401 重试）、`internal/proxy`（处理器、路径归一化与直连模式）、`httpclient`（传输配置与请求头注入）、`cmd/freecode-proxy`（参数辅助函数）。用 `httptest` 模拟中继与上游 API，不需要启动 freecode。

验证是否可用：

```bash
curl http://127.0.0.1:8787/health
```

正常返回示例：

```json
{
  "ok": true,
  "config": "C:\\Users\\<user>\\.freecode\\native\\desktop\\config\\opencode\\opencode.json",
  "relay": {
    "origin": "http://127.0.0.1:50650",
    "baseURL": "http://127.0.0.1:50650/v1",
    "defaultModel": "freecode/free",
    "models": ["freecode/free", "freecode/muse-ember", "freecode/gemini-neon"]
  },
  "relayReachable": true,
  "error": null
}
```

`relayReachable: true` 表示 freecode 中继连通；`ok: false` 且带 `error` 时说明配置缺失或 freecode 未登录。

直连模式（`--direct`）的 `/health` 返回示例：

```json
{
  "apiOrigin": "https://api.freecode.sh",
  "credential": "C:\\Users\\<user>\\.freecode\\native\\desktop\\session.json",
  "defaultModel": "freecode/free",
  "mode": "direct",
  "models": ["freecode/free"],
  "ok": true
}
```

## 客户端接入

核心只有两项：**base URL 指向 `http://127.0.0.1:8787`**，**API Key 随便填一个非空值**。协议为 Anthropic Messages API（`POST /v1/messages`）。

### 环境变量方式（Claude Code 等兼容工具）

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
export ANTHROPIC_AUTH_TOKEN=freecode
export ANTHROPIC_MODEL=freecode/free
```

Windows PowerShell：

```powershell
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787"
$env:ANTHROPIC_AUTH_TOKEN = "freecode"
$env:ANTHROPIC_MODEL = "freecode/free"
```

### curl

```bash
curl http://127.0.0.1:8787/v1/messages \
  -H "content-type: application/json" \
  -H "anthropic-version: 2023-06-01" \
  -d '{"model":"freecode/free","max_tokens":64,"messages":[{"role":"user","content":"只回复两个字：你好"}]}'
```

### Python（anthropic SDK）

```python
from anthropic import Anthropic

client = Anthropic(base_url="http://127.0.0.1:8787", api_key="freecode")
msg = client.messages.create(
    model="freecode/free",
    max_tokens=256,
    messages=[{"role": "user", "content": "用一句话解释什么是反向代理"}],
)
print(msg.content[0].text)
```

### Node.js（@anthropic-ai/sdk）

```javascript
import Anthropic from '@anthropic-ai/sdk'

const client = new Anthropic({ baseURL: 'http://127.0.0.1:8787', apiKey: 'freecode' })
const msg = await client.messages.create({
  model: 'freecode/free',
  max_tokens: 256,
  messages: [{ role: 'user', content: '用一句话解释什么是反向代理' }],
})
console.log(msg.content[0].text)
```

### 图形化客户端（Cline / Roo Code / Cherry Studio 等）

在「自定义 / Anthropic 兼容」供应商里填：

- Base URL：`http://127.0.0.1:8787`
- API Key：任意非空字符串
- Model：`freecode/free`（或下表其他 id）
- 若客户端会自动拼接 `/v1`，两种写法都能被识别（代理会把 `/messages`、`/v1/v1/messages` 归一化为 `/v1/messages`）。

## 可用模型

`GET /v1/models` 在直连模式下返回 `funded-models` 的清单，在中继模式下返回 freecode 配置里的模型清单，读不到时回退到内置列表：

| model id | 名称 |
| --- | --- |
| `freecode/free` | DeepSeek 4.1 Flash 12-14（默认） |
| `freecode/muse-ember` | Muse Ember 1.1 |
| `freecode/gemini-neon` | Gemini Helium |

- 省略 `freecode/` 前缀（如 `free`、`muse-ember`）同样可用。
- 请求里的未知模型不会报错，而是打印 `[model] xxx -> 默认模型` 并降级为默认模型。
- 想强制所有请求用同一个模型：`--model freecode/muse-ember` 或 `FREECODE_PROXY_MODEL=freecode/muse-ember`。

## HTTP 端点

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/v1/messages` | 转发到 freecode 中继（直连模式下直接调用 `api.freecode.sh`），流式 SSE 原样透传，透传 `x-freecode-request-id`、`x-freecode-trace-id`、`x-should-retry`、`retry-after` |
| POST | `/v1/messages/count_tokens` | 本地粗估 `input_tokens`（`ceil(JSON 长度 / 4)`，最小 1），不调用上游 |
| GET | `/v1/models` | 模型列表（Anthropic 风格 `data` 数组；直连模式来自 `funded-models`） |
| GET | `/health` | 配置路径/凭据来源、中继地址或 API 地址、模型清单、连通性 |

## 会话与上下文

- 请求带 `x-freecode-conversation`（也接受 `x-session-id`、`x-conversation-id`）时直接使用该会话 ID，格式为 `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`。
- 未提供时，用「首条 user 消息 + system 前 2000 字符」的 SHA-256 生成稳定的 `ses_xxx`，因此同一段对话会自动归到同一会话。
- 某个会话首次出现时记录时间戳，通过 `x-freecode-conversation-created-at` 传给中继；最多缓存 500 个会话。

## 图片处理

`content` 里的 `type: "image"` + `source.type: "base64"` 会被改成 URL 形式：

1. `HEAD` 查是否已存在（中继模式 `/model-media?sha256=<digest>`，直连模式 `/api/workspace/native-model-media?sha256=<digest>`），命中则取回跳转 URL；
2. 404 时 `PUT` 上传二进制（带 `content-type`），取返回的 `url`；
3. 拿到 `https://` 地址后把 block 改写为 `{ "type": "url", "url": ... }`。

仅处理 png / jpeg / webp / gif，单张 ≤ 8MB；任何失败都会保留原始 base64 继续转发。设置 `FREECODE_PROXY_MEDIA=0` 可整体关闭该行为。

## 配置项

命令行参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--port <n>` | 8787 | 监听端口 |
| `--host <addr>` | 127.0.0.1 | 监听地址 |
| `--model <id>` | 空 | 强制覆盖所有请求的 model |
| `--direct` | 开 | 直连模式（默认开启）：不依赖 freecode 桌面端，直接调用 `api.freecode.sh`；`--direct=false` 切回中继模式 |
| `--relay` | 关 | 中继模式：转发到 freecode 桌面端的本机中继（等同 `--direct=false`） |
| `--own-login` | 关 | 直连模式下使用独立凭据文件 `~/.freecode-direct/credentials.json` |
| `--attest` | 开 | 直连模式下启用 Windows TPM 设备证明；`--attest=false` 关闭 |
| `--debug` | 关 | 直连模式打印调试日志（不含凭据） |
| `--version` | — | 显示版本号 |
| `-h`, `--help` | — | 帮助 |

环境变量：

| 变量 | 说明 |
| --- | --- |
| `FREECODE_PROXY_PORT` | 同 `--port` |
| `FREECODE_PROXY_HOST` | 同 `--host` |
| `FREECODE_PROXY_MODEL` | 同 `--model` |
| `FREECODE_PROXY_MEDIA` | 设为 `0` 关闭图片上传改写 |
| `FREECODE_PROXY_DIRECT` | 设为 `0` 切回中继模式（默认直连） |
| `FREECODE_PROXY_ATTEST` | 设为 `0` 关闭直连模式的 TPM 设备证明（默认开启） |
| `FREECODE_PROXY_CONFIG` | 手动指定 freecode 配置文件路径（仅中继模式） |
| `FREECODE_HOME` | freecode 数据根目录，覆盖默认的 `~/.freecode/native` |

配置文件默认位置：`%USERPROFILE%\.freecode\native\desktop\config\opencode\opencode.json`，需要 `providers.freecode.settings.baseURL` 与 `providers.freecode.settings.apiKey`。代理按文件 `mtime` 缓存，freecode 重启换了中继端口后会自动重读，**无需重启代理**。

## 已知限制

- 请求体上限 16MB，超出返回 413。
- 未传 `max_tokens` 时补 8192。
- `count_tokens` 是字符估算，不是真实分词结果，仅用于避免客户端报错。
- 只支持 Messages API；OpenAI 风格 `/v1/chat/completions` 未实现。
- 代理不校验入站 API Key，**仅限本机使用**，不要把监听地址改成 `0.0.0.0` 或暴露到公网。

## 故障排查

| 现象 | 原因与处理 |
| --- | --- |
| 503 `找不到 freecode 配置` | 仅中继模式：freecode 未安装/未启动/未登录；先打开 freecode 并登录，脚本会自动重试 |
| 502 `无法连接 freecode 本机中继` | 仅中继模式：freecode 已退出或刚重启；重新运行启动脚本 |
| 直连启动报 `解密 freecode session 失败` | 先启动 freecode 桌面端登录一次，或改用 `node node\freecode-direct.mjs login --own-login` 生成独立凭据后加 `--own-login`；需要中继模式请加 `--relay` |
| 直连报 `刷新令牌失败: HTTP 400/401` | 登录已过期或被桌面端重新登录覆盖；重新登录 freecode 或重新生成独立凭据 |
| 直连报 `直连 api.freecode.sh 失败` | 检查网络能否访问 `https://api.freecode.sh`；加 `--debug` 查看请求路径 |
| 直连 `/v1/messages` 报 `403 desktop_client_required` | 请求没有按 rc.2045 桌面引擎的可恢复推理格式发送（缺少 `opencode` User-Agent、resumable/progress 头或 `freecode_attempt` gzip 封装）。使用带 `internal/direct/resume.go` 的 Go 版（v1.1.0 起）；若仍出现，确认上游最终响应包络中的错误是来自终态记录，而不是外层 HTTP 层被中间代理改写 |
| `端口 8787 已被占用` | 换端口：`--port 9000` |
| 日志出现 `[model] xxx -> freecode/free` | 模型名不在白名单，已被降级；改用上表 id |
| 日志出现 `[media] 上传失败，保留 base64` | 图片上传失败，请求仍会继续，可忽略或加 `FREECODE_PROXY_MEDIA=0` |
| 客户端报 401/403 | 客户端未填 API Key；随便填一个非空值即可 |
| 关闭窗口后代理也退出 | 属于正常行为；需要常驻可挂到任务计划或用 `pm2`/`nssm` 托管 |

## 注意事项

- `dist/` 是构建产物目录（已在 `.gitignore` 中忽略），重新编译用 `scripts\build.cmd`。
- 批处理脚本（`start-freecode-proxy.cmd`、`scripts\build.cmd`）为 UTF-8（无 BOM）+ CRLF 编码，靠 `chcp 65001` 正常显示中文；请勿加回 BOM，否则 cmd 会把首行 `@echo off` 当成命令报错。
- 代理日志会输出 `relayKey` 的掩码（首 6 位 + 末 4 位），请勿把完整日志发到外部。
- 直连模式会读写 freecode 的登录凭据（`session.json` 或 `~/.freecode-direct/credentials.json`），`--debug` 日志只打印请求方法与 URL，不打印令牌与私钥；请勿把凭据文件发给他人。
- 直连模式复用 freecode 账号额度，仅建议个人在本机使用，注意遵守 FreeCode 服务条款，不要公开分发或用于多账号共享。
- TPM 设备覆盖证明目前仅支持 Windows；非 Windows 平台会以 `unavailable` 上报。它不影响推理；引擎可恢复推理协议在所有平台都可用。
