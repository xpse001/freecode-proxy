#!/usr/bin/env node
// freecode-proxy.mjs — 把 Anthropic Messages API 请求转发到 freecode 桌面端的本机中继（Node.js 参考实现）。
//
// 请求链路：
//
//	客户端 ──► freecode-proxy.mjs ──► freecode 本机中继 (/v1) ──► 模型
//
// 与 Go 版（freecode-proxy.go）行为一致：代理本身不持有凭证，每次转发前从 freecode 的本地配置
// 读取中继地址与 relayKey，注入 Authorization: Bearer <relayKey> 后转发，并把响应（含 SSE 流）逐块回写。
//
// 提供的端点：
//
//	POST /v1/messages              转发到中继（流式 SSE 原样透传）
//	POST /v1/messages/count_tokens 本地粗估 input_tokens，不调用上游
//	GET  /v1/models                模型列表（优先读 freecode 配置，读不到用内置列表）
//	GET  /health                   配置路径、中继信息与连通性
//
// 文件按以下顺序组织：启动参数 → 常量 → 配置加载 → 会话 → 模型归一化 → 媒体上传 → HTTP 工具 → 处理器 → 路由与入口。
//
// 用法:
//   node freecode-proxy.mjs [--port 8787] [--host 127.0.0.1] [--model freecode/free]
//
// 环境变量:
//   FREECODE_PROXY_PORT     监听端口（默认 8787）
//   FREECODE_PROXY_HOST     监听地址（默认 127.0.0.1）
//   FREECODE_PROXY_MODEL    强制覆盖请求里的 model
//   FREECODE_PROXY_MEDIA    设为 0 关闭 base64 图片上传改写（默认开启）
//   FREECODE_PROXY_CONFIG   覆盖 freecode 配置文件路径（默认自动定位）
//   FREECODE_HOME           同 freecode 运行时，覆盖数据根目录
//
// 其他 agent 框架把 Anthropic base URL 指向 http://127.0.0.1:8787，API Key 随便填。
// 需要 freecode 桌面端保持运行（可在菜单里勾选 "Keep running when the window closes"）。

import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { once } from 'node:events'
import { createHash } from 'node:crypto'

// ---- 启动参数与常量 ----

// 解析命令行参数：支持 --port/--host/--model 的「空格分隔」与「= 连接」两种写法。
const args = parseArgs(process.argv.slice(2))
if (args.help) {
  printHelp()
  process.exit(0)
}

const HOST = args.host || process.env.FREECODE_PROXY_HOST || '127.0.0.1' // 监听地址，默认只监听回环
const PORT = Number(args.port || process.env.FREECODE_PROXY_PORT || 8787) // 监听端口
const FORCE_MODEL = args.model || process.env.FREECODE_PROXY_MODEL || '' // 非空时强制覆盖所有请求的 model
const ENABLE_MEDIA = (process.env.FREECODE_PROXY_MEDIA ?? '1') !== '0' // 是否把 base64 图片上传并改写为 url
const MAX_BODY = 16 * 1024 * 1024 // 请求体上限 16MB，超出返回 413
const MAX_IMAGE_BYTES = 8 * 1024 * 1024 // 单张 base64 图片解码后的上限 8MB，超出则保留原样

// 内置的已知模型名（带或不带 freecode/ 前缀都算），用于判断请求里的 model 是否需要降级为默认模型。
const KNOWN_MODELS = new Set([
  'free', 'freecode/free',
  'muse-ember', 'freecode/muse-ember',
  'gemini-neon', 'freecode/gemini-neon',
  'gpt-astra', 'freecode/gpt-astra',
  'ergo', 'freecode/ergo',
])
// 读不到 freecode 配置时 /v1/models 的回退列表。
const MODEL_LIST = [
  { id: 'freecode/free', display_name: 'DeepSeek 4.1 Flash 12-14' },
  { id: 'freecode/muse-ember', display_name: 'Muse Ember 1.1' },
  { id: 'freecode/gemini-neon', display_name: 'Gemini Helium' },
]

// parseArgs 解析命令行参数，返回 { help?, port?, host?, model? }。
function parseArgs(argv) {
  const out = {}
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '-h' || a === '--help') out.help = true
    else if (a === '--port') out.port = argv[++i]
    else if (a === '--host') out.host = argv[++i]
    else if (a === '--model') out.model = argv[++i]
    else if (a.startsWith('--port=')) out.port = a.slice(7)
    else if (a.startsWith('--host=')) out.host = a.slice(7)
    else if (a.startsWith('--model=')) out.model = a.slice(8)
  }
  return out
}

// printHelp 打印用法说明（--help / -h）。
function printHelp() {
  console.log(`freecode-proxy — Anthropic Messages API -> freecode 本机中继

用法: node freecode-proxy.mjs [选项]

选项:
  --port <n>     监听端口（默认 8787，或 FREECODE_PROXY_PORT）
  --host <addr>  监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）
  --model <id>   强制覆盖请求里的 model（默认按 freecode 配置里的模型列表透传，未知模型映射为默认模型）
  -h, --help     显示帮助

端点:
  POST /v1/messages              转发到 freecode 中继（流式 SSE 原样透传）
  POST /v1/messages/count_tokens 本地估算 input_tokens
  GET  /v1/models                列出内置模型
  GET  /health                   查看中继配置与连通性`)
}

// ---- 配置加载 ----

// configPath 返回 freecode 配置文件路径：
// 优先 FREECODE_PROXY_CONFIG；其次 FREECODE_HOME/config/opencode/opencode.json；
// 默认 ~/.freecode/native/desktop/config/opencode/opencode.json。
function configPath() {
  if (process.env.FREECODE_PROXY_CONFIG) return process.env.FREECODE_PROXY_CONFIG
  const dataRoot = process.env.FREECODE_HOME || path.join(os.homedir(), '.freecode', 'native')
  const root = process.env.FREECODE_HOME ? dataRoot : path.join(dataRoot, 'desktop')
  return path.join(root, 'config', 'opencode', 'opencode.json')
}

// 最近一次解析结果，按「路径 + mtime」缓存；freecode 重启换端口后自动失效重读。
let cached = { path: '', mtimeMs: 0, relay: null }

// loadRelay 读取并解析 freecode 配置，返回当前可用的中继信息：
// { baseURL, apiKey, origin, models: [{ id, label }], defaultModel }。
// baseURL 必须是本机回环地址（127.0.0.1 / localhost），避免把 relayKey 发到外部主机。
function loadRelay() {
  const p = configPath()
  let st
  try {
    st = fs.statSync(p)
  } catch {
    throw new Error(`找不到 freecode 配置: ${p}（freecode 是否已启动并登录？）`)
  }
  // 命中缓存：路径与修改时间都没变，直接复用上次解析结果。
  if (cached.path === p && cached.mtimeMs === st.mtimeMs && cached.relay) return cached.relay
  let cfg
  try {
    cfg = JSON.parse(fs.readFileSync(p, 'utf8'))
  } catch (e) {
    throw new Error(`读取 freecode 配置失败: ${p}: ${e.message}`)
  }
  const settings = cfg?.providers?.freecode?.settings
  const baseURL = settings?.baseURL
  const apiKey = settings?.apiKey
  if (typeof baseURL !== 'string' || typeof apiKey !== 'string' || !baseURL || !apiKey) {
    throw new Error('配置里缺少 providers.freecode.settings.baseURL / apiKey')
  }
  // 只信任本机中继：relayKey 只会发给 127.0.0.1 / localhost。
  const u = new URL(baseURL)
  if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') {
    throw new Error(`baseURL 不是本机中继: ${baseURL}`)
  }
  // 按配置里的书写顺序解析模型清单（Object.entries 保持插入顺序）。
  const modelMap = cfg?.providers?.freecode?.models
  const models = modelMap && typeof modelMap === 'object' && !Array.isArray(modelMap)
    ? Object.entries(modelMap).map(([id, m]) => ({
        id,
        label: typeof m?.name === 'string' && m.name ? m.name : id,
      }))
    : []
  const defaultModel = typeof cfg?.model === 'string' && cfg.model ? cfg.model : 'freecode/free'
  // origin 只保留 scheme://host，用于访问 /model-media、/model-fallback 等非 /v1 路径。
  const relay = { baseURL: baseURL.replace(/\/+$/, ''), apiKey, origin: u.origin, models, defaultModel }
  cached = { path: p, mtimeMs: st.mtimeMs, relay }
  return relay
}

// ---- 会话 ----

// 会话 ID -> 首次出现时间（Unix 毫秒），通过 x-freecode-conversation-created-at 传给中继。
// Map 保持插入顺序，超过 500 条时删除最早插入的会话（FIFO）。
const conversations = new Map()

// conversationFor 决定一次请求归属的会话 ID：
//  1. 优先使用请求头 x-freecode-conversation / x-session-id / x-conversation-id（格式合法才采用）；
//  2. 否则用「首条 user 消息的 content + system 前 2000 字符」的 SHA-256 派生稳定 ID，
//     同一段对话的后续请求会自然落到同一个会话。
function conversationFor(req, body) {
  const supplied = req.headers['x-freecode-conversation'] || req.headers['x-session-id'] || req.headers['x-conversation-id']
  if (typeof supplied === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(supplied)) return supplied
  const first = Array.isArray(body?.messages) ? body.messages.find((m) => m?.role === 'user') : undefined
  const seed = JSON.stringify(first?.content ?? first ?? '') + '|' + JSON.stringify(body?.system ?? '').slice(0, 2000)
  // 取前 16 字节（32 位十六进制）作为会话 ID，前缀 ses_ 与 freecode 的会话命名一致。
  return 'ses_' + createHash('sha256').update(seed).digest('hex').slice(0, 32)
}

// createdAtFor 返回会话 id 的首次出现时间；首次见到时记录当前时间并返回。
function createdAtFor(id) {
  let t = conversations.get(id)
  if (!t) {
    t = Date.now()
    conversations.set(id, t)
    if (conversations.size > 500) conversations.delete(conversations.keys().next().value)
  }
  return t
}

// ---- 模型归一化 ----

// normalizeModel 就地修正请求体里的 model 与 max_tokens：
//   - 设置了 FORCE_MODEL 时无条件覆盖；
//   - model 缺失或不在已知清单里时降级为默认模型（未知模型会打一行日志）；
//   - 未传 max_tokens 时补 8192，避免上游因缺少必填字段报错。
function normalizeModel(body, relay) {
  const known = new Set(KNOWN_MODELS)
  for (const m of relay.models) {
    known.add(m.id)
    known.add('freecode/' + m.id)
  }
  if (FORCE_MODEL) {
    body.model = FORCE_MODEL
  } else if (typeof body.model !== 'string' || !body.model) {
    body.model = relay.defaultModel
  } else if (!known.has(body.model)) {
    console.log(`[model] ${body.model} -> ${relay.defaultModel}`)
    body.model = relay.defaultModel
  }
  if (body.max_tokens === undefined) body.max_tokens = 8192
}

// ---- 媒体上传 ----

// rewriteImages 把 base64 图片上传到中继的 /model-media，成功后替换为 url 形式。
//
// 只处理 messages[].content[] 里 type=image 且 source.type=base64 的块；
// mime 仅限 png/jpeg/webp/gif，解码后 1 字节到 8MB 之间。
// 任何一步失败都保留原始 base64 继续转发，不影响请求本身。
async function rewriteImages(relay, conversation, body) {
  if (!ENABLE_MEDIA || !Array.isArray(body?.messages)) return
  for (const msg of body.messages) {
    if (!Array.isArray(msg?.content)) continue
    for (const block of msg.content) {
      if (block?.type !== 'image' || block?.source?.type !== 'base64') continue
      const mime = block.source.media_type
      // 只上传中继支持的图片格式。
      if (!/^image\/(png|jpeg|webp|gif)$/.test(mime || '')) continue
      const bytes = Buffer.from(block.source.data || '', 'base64')
      // 空数据或超过 8MB 的图片保持原样。
      if (!bytes.length || bytes.length > MAX_IMAGE_BYTES) continue
      // 以内容的 SHA-256 作为去重键：先 HEAD 查重，命中直接复用 Location；404 再 PUT 上传。
      const digest = createHash('sha256').update(bytes).digest('hex')
      try {
        const url = new URL('/model-media', relay.origin)
        url.searchParams.set('sha256', digest)
        const headers = { authorization: `Bearer ${relay.apiKey}`, 'x-freecode-conversation': conversation }
        let mediaUrl
        const head = await fetch(url, { method: 'HEAD', headers, redirect: 'error', signal: AbortSignal.timeout(15000) })
        if (head.ok) {
          mediaUrl = head.headers.get('location')
        } else if (head.status === 404) {
          const put = await fetch(url, {
            method: 'PUT',
            headers: { ...headers, 'content-type': mime },
            body: bytes,
            redirect: 'error',
            signal: AbortSignal.timeout(15000),
          })
          if (!put.ok) throw new Error(`upload HTTP ${put.status}`)
          // 上传成功，响应体形如 {"url": "https://..."}。
          const json = await put.json()
          mediaUrl = json?.url
        } else {
          throw new Error(`lookup HTTP ${head.status}`)
        }
        // 只接受 https 地址，避免把非预期协议写进请求体。
        if (typeof mediaUrl === 'string' && mediaUrl.startsWith('https://')) {
          block.source = { type: 'url', url: mediaUrl }
        }
      } catch (e) {
        console.warn(`[media] 上传失败，保留 base64: ${e.message}`)
      }
    }
  }
}

// ---- HTTP 工具 ----

// sendJson 写出一个 JSON 响应：固定 content-type 与 no-store；响应头已发出时直接结束。
function sendJson(res, status, value) {
  if (res.headersSent) return res.end()
  const body = JSON.stringify(value)
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
  res.end(body)
}

// sendError 按 Anthropic 的错误格式写出响应：
// {"type":"error","error":{"type":type,"message":message}}。
function sendError(res, status, type, message) {
  sendJson(res, status, { type: 'error', error: { type, message } })
}

// readBody 读取完整请求体；超过 16MB 时抛出带 status=413 的错误。
async function readBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > MAX_BODY) throw Object.assign(new Error('request_too_large'), { status: 413 })
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

// ---- 处理器 ----

// handleMessages 处理 POST /v1/messages，是代理的核心转发流程：
//
//	读中继配置 → 读请求体 → 归一化模型 → 计算会话 ID → 改写图片 → 转发到中继 → 流式回写响应
//
// 错误映射：配置缺失 503、请求体超限 413、非法 JSON 400、中继不可达 502。
async function handleMessages(req, res) {
  // 1. 读取中继配置（带 mtime 缓存，freecode 重启后自动重读）。
  let relay
  try {
    relay = loadRelay()
  } catch (e) {
    return sendError(res, 503, 'api_error', e.message)
  }

  // 2. 读取并解析请求体。
  let body
  try {
    const raw = await readBody(req)
    body = JSON.parse(raw.toString('utf8'))
  } catch (e) {
    if (e.status === 413) return sendError(res, 413, 'invalid_request_error', '请求体超过 16MB 限制')
    return sendError(res, 400, 'invalid_request_error', '请求体不是合法 JSON')
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return sendError(res, 400, 'invalid_request_error', '请求体必须是 JSON 对象')
  }

  // 3. 归一化模型名与 max_tokens。
  normalizeModel(body, relay)
  // 4. 确定会话 ID 及其首次出现时间。
  const conversation = conversationFor(req, body)
  const createdAt = createdAtFor(conversation)
  // 5. 可选：把 base64 图片上传到中继并改写为 url。
  if (ENABLE_MEDIA) await rewriteImages(relay, conversation, body)

  // 客户端断开时中止上游请求，避免继续占用中继连接。
  const controller = new AbortController()
  res.on('close', () => {
    if (!res.writableEnded) controller.abort()
  })

  const started = Date.now()
  // 6. 构造上游请求：注入 relayKey 与会话头；中继不可达时返回 502 并提示原因。
  let upstream
  try {
    upstream = await fetch(relay.baseURL + '/messages', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${relay.apiKey}`,
        'x-freecode-conversation': conversation,
        'x-freecode-conversation-created-at': String(createdAt),
      },
      body: Buffer.from(JSON.stringify(body), 'utf8'),
      redirect: 'error',
      signal: controller.signal,
    })
  } catch (e) {
    if (controller.signal.aborted) return
    const reason = e?.cause?.code || e?.message || String(e)
    console.warn(`[proxy] 中继不可达 (${relay.origin}): ${reason}`)
    return sendError(
      res,
      502,
      'api_error',
      `无法连接 freecode 本机中继 (${relay.origin}): ${reason}。请确认 freecode 正在运行；若刚重启过，代理会自动重读配置。`,
    )
  }

  // 7. 透传上游的 content-type 与关键响应头，状态码原样返回。
  const headers = {
    'content-type': upstream.headers.get('content-type') || 'application/json',
    'cache-control': 'no-store',
  }
  for (const name of ['x-freecode-request-id', 'x-freecode-trace-id', 'x-should-retry', 'retry-after']) {
    const v = upstream.headers.get(name)
    if (v) headers[name] = v
  }
  res.writeHead(upstream.status, headers)

  // 8. 逐块回写响应体；下游写不动（背压）时等 drain 再继续，保证 SSE 流式输出。
  if (upstream.body) {
    try {
      for await (const chunk of upstream.body) {
        if (!res.write(chunk)) await once(res, 'drain')
      }
    } catch (e) {
      if (!controller.signal.aborted) console.warn(`[proxy] 流中断: ${e?.message || e}`)
    }
  }
  res.end()
  // 9. 记录一条访问日志（模型、会话、状态码、耗时）。
  console.log(`[proxy] POST /v1/messages model=${body.model} conv=${conversation} -> ${upstream.status} (${Date.now() - started}ms)`)
}

// handleCountTokens 处理 POST /v1/messages/count_tokens。
// 不调用上游，只把请求体重新序列化后按「字符数 / 4 向上取整」粗估 input_tokens，最小为 1。
async function handleCountTokens(req, res) {
  try {
    const raw = await readBody(req)
    const body = JSON.parse(raw.toString('utf8'))
    const input_tokens = Math.max(1, Math.ceil(JSON.stringify(body).length / 4))
    sendJson(res, 200, { input_tokens })
  } catch (e) {
    if (e.status === 413) return sendError(res, 413, 'invalid_request_error', '请求体超过 16MB 限制')
    sendError(res, 400, 'invalid_request_error', '请求体不是合法 JSON')
  }
}

// handleModels 处理 GET /v1/models：优先返回 freecode 配置里的模型清单（补上 freecode/ 前缀），
// 读不到配置或清单为空时回退到内置列表。
function handleModels(res) {
  let list = MODEL_LIST
  try {
    const relay = loadRelay()
    if (relay.models.length) {
      list = relay.models.map((m) => ({ id: 'freecode/' + m.id, display_name: m.label }))
    }
  } catch {}
  // created_at 用固定占位时间，客户端只关心 id 与 display_name。
  const created_at = new Date(0).toISOString()
  const data = list.map((m) => ({ type: 'model', id: m.id, display_name: m.display_name, created_at }))
  sendJson(res, 200, { data, has_more: false, first_id: data[0]?.id ?? null, last_id: data.at(-1)?.id ?? null })
}

// handleHealth 处理 GET /health：返回配置路径与中继信息，并实时探测中继的 /model-fallback
// 判断是否连通（1.5 秒超时）。配置缺失时返回 503，其余情况返回 200。
// ok 表示配置是否可用；relayReachable 表示中继是否连通；error 非空时说明原因。
async function handleHealth(res) {
  const info = { ok: true, config: configPath(), relay: null, relayReachable: false, error: null }
  try {
    const relay = loadRelay()
    info.relay = {
      origin: relay.origin,
      baseURL: relay.baseURL,
      defaultModel: relay.defaultModel,
      models: relay.models.map((m) => 'freecode/' + m.id),
    }
    // 实时探测中继：GET /model-fallback，2xx 视为可达。
    try {
      const r = await fetch(relay.origin + '/model-fallback', {
        headers: { authorization: `Bearer ${relay.apiKey}` },
        redirect: 'error',
        signal: AbortSignal.timeout(1500),
      })
      await r.body?.cancel()
      info.relayReachable = r.ok
    } catch (e) {
      info.error = e?.cause?.code || e?.message || String(e)
    }
  } catch (e) {
    info.ok = false
    info.error = e.message
  }
  sendJson(res, info.ok ? 200 : 503, info)
}

// ---- 路由与入口 ----

// normalizePath 归一化请求路径，兼容客户端自动拼接 /v1 的各种写法：
//   - 去掉末尾斜杠；
//   - 折叠重复的 /v1 前缀（/v1/v1/messages → /v1/messages）；
//   - 把裸的 /messages、/messages/count_tokens、/models 补成 /v1/...。
function normalizePath(pathname) {
  let p = pathname.replace(/\/+$/, '') || '/'
  while (p.startsWith('/v1/v1')) p = p.slice(3)
  if (p === '/messages' || p === '/messages/count_tokens' || p === '/models') p = '/v1' + p
  return p
}

// HTTP 服务入口：所有路径先归一化再按「方法 + 路径」分发；方法不匹配或未知路径返回 404。
const server = http.createServer(async (req, res) => {
  const pathname = normalizePath(new URL(req.url || '/', 'http://127.0.0.1').pathname)
  try {
    if (req.method === 'POST' && pathname === '/v1/messages') return await handleMessages(req, res)
    if (req.method === 'POST' && pathname === '/v1/messages/count_tokens') return await handleCountTokens(req, res)
    if (req.method === 'GET' && pathname === '/v1/models') return handleModels(res)
    if (req.method === 'GET' && pathname === '/health') return await handleHealth(res)
    sendError(res, 404, 'not_found_error', `未知路由: ${req.method} ${pathname}`)
  } catch (e) {
    console.error('[proxy] 未处理错误:', e)
    sendError(res, 500, 'api_error', e?.message || 'internal error')
  }
})

// 监听失败：端口被占用时给出明确提示，其余错误打印原因后退出。
server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    console.error(`端口 ${PORT} 已被占用，换一个端口: --port <n>`)
  } else {
    console.error('代理启动失败:', e.message)
  }
  process.exit(1)
})

// 启动信息：监听地址、配置路径、中继地址与掩码后的 relayKey。
server.listen(PORT, HOST, () => {
  console.log(`freecode-proxy 已启动: http://${HOST}:${PORT}`)
  console.log(`配置文件: ${configPath()}`)
  try {
    const relay = loadRelay()
    const masked = relay.apiKey.length > 12 ? `${relay.apiKey.slice(0, 6)}…${relay.apiKey.slice(-4)}` : '***'
    console.log(`中继地址: ${relay.baseURL}`)
    console.log(`已读取 relayKey: ${masked}（转发时自动带 Authorization: Bearer <relayKey>）`)
  } catch (e) {
    console.warn(`[warn] ${e.message}`)
  }
  console.log('把其他框架的 Anthropic base URL 指向上面的地址，模型填 freecode/free，API Key 随便填。')
})

// 收到 Ctrl+C / SIGTERM 后停止接收新请求，最多等 500ms 让在途请求结束。
for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(() => process.exit(0))
    setTimeout(() => process.exit(0), 500).unref()
  })
}
