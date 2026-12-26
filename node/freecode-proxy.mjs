#!/usr/bin/env node
// freecode-proxy.mjs — 把 Anthropic Messages API 请求转发到 freecode 桌面端的本机中继（路线 A）。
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

const args = parseArgs(process.argv.slice(2))
if (args.help) {
  printHelp()
  process.exit(0)
}

const HOST = args.host || process.env.FREECODE_PROXY_HOST || '127.0.0.1'
const PORT = Number(args.port || process.env.FREECODE_PROXY_PORT || 8787)
const FORCE_MODEL = args.model || process.env.FREECODE_PROXY_MODEL || ''
const ENABLE_MEDIA = (process.env.FREECODE_PROXY_MEDIA ?? '1') !== '0'
const MAX_BODY = 16 * 1024 * 1024
const MAX_IMAGE_BYTES = 8 * 1024 * 1024

const KNOWN_MODELS = new Set([
  'free', 'freecode/free',
  'muse-ember', 'freecode/muse-ember',
  'gemini-neon', 'freecode/gemini-neon',
  'gpt-astra', 'freecode/gpt-astra',
  'ergo', 'freecode/ergo',
])
const MODEL_LIST = [
  { id: 'freecode/free', display_name: 'DeepSeek 4.1 Flash 12-14' },
  { id: 'freecode/muse-ember', display_name: 'Muse Ember 1.1' },
  { id: 'freecode/gemini-neon', display_name: 'Gemini Helium' },
]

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

function configPath() {
  if (process.env.FREECODE_PROXY_CONFIG) return process.env.FREECODE_PROXY_CONFIG
  const dataRoot = process.env.FREECODE_HOME || path.join(os.homedir(), '.freecode', 'native')
  const root = process.env.FREECODE_HOME ? dataRoot : path.join(dataRoot, 'desktop')
  return path.join(root, 'config', 'opencode', 'opencode.json')
}

let cached = { path: '', mtimeMs: 0, relay: null }

function loadRelay() {
  const p = configPath()
  let st
  try {
    st = fs.statSync(p)
  } catch {
    throw new Error(`找不到 freecode 配置: ${p}（freecode 是否已启动并登录？）`)
  }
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
  const u = new URL(baseURL)
  if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') {
    throw new Error(`baseURL 不是本机中继: ${baseURL}`)
  }
  const modelMap = cfg?.providers?.freecode?.models
  const models = modelMap && typeof modelMap === 'object' && !Array.isArray(modelMap)
    ? Object.entries(modelMap).map(([id, m]) => ({
        id,
        label: typeof m?.name === 'string' && m.name ? m.name : id,
      }))
    : []
  const defaultModel = typeof cfg?.model === 'string' && cfg.model ? cfg.model : 'freecode/free'
  const relay = { baseURL: baseURL.replace(/\/+$/, ''), apiKey, origin: u.origin, models, defaultModel }
  cached = { path: p, mtimeMs: st.mtimeMs, relay }
  return relay
}

const conversations = new Map()

function conversationFor(req, body) {
  const supplied = req.headers['x-freecode-conversation'] || req.headers['x-session-id'] || req.headers['x-conversation-id']
  if (typeof supplied === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(supplied)) return supplied
  const first = Array.isArray(body?.messages) ? body.messages.find((m) => m?.role === 'user') : undefined
  const seed = JSON.stringify(first?.content ?? first ?? '') + '|' + JSON.stringify(body?.system ?? '').slice(0, 2000)
  return 'ses_' + createHash('sha256').update(seed).digest('hex').slice(0, 32)
}

function createdAtFor(id) {
  let t = conversations.get(id)
  if (!t) {
    t = Date.now()
    conversations.set(id, t)
    if (conversations.size > 500) conversations.delete(conversations.keys().next().value)
  }
  return t
}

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

async function rewriteImages(relay, conversation, body) {
  if (!ENABLE_MEDIA || !Array.isArray(body?.messages)) return
  for (const msg of body.messages) {
    if (!Array.isArray(msg?.content)) continue
    for (const block of msg.content) {
      if (block?.type !== 'image' || block?.source?.type !== 'base64') continue
      const mime = block.source.media_type
      if (!/^image\/(png|jpeg|webp|gif)$/.test(mime || '')) continue
      const bytes = Buffer.from(block.source.data || '', 'base64')
      if (!bytes.length || bytes.length > MAX_IMAGE_BYTES) continue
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
          const json = await put.json()
          mediaUrl = json?.url
        } else {
          throw new Error(`lookup HTTP ${head.status}`)
        }
        if (typeof mediaUrl === 'string' && mediaUrl.startsWith('https://')) {
          block.source = { type: 'url', url: mediaUrl }
        }
      } catch (e) {
        console.warn(`[media] 上传失败，保留 base64: ${e.message}`)
      }
    }
  }
}

function sendJson(res, status, value) {
  if (res.headersSent) return res.end()
  const body = JSON.stringify(value)
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
  res.end(body)
}

function sendError(res, status, type, message) {
  sendJson(res, status, { type: 'error', error: { type, message } })
}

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

async function handleMessages(req, res) {
  let relay
  try {
    relay = loadRelay()
  } catch (e) {
    return sendError(res, 503, 'api_error', e.message)
  }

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

  normalizeModel(body, relay)
  const conversation = conversationFor(req, body)
  const createdAt = createdAtFor(conversation)
  if (ENABLE_MEDIA) await rewriteImages(relay, conversation, body)

  const controller = new AbortController()
  res.on('close', () => {
    if (!res.writableEnded) controller.abort()
  })

  const started = Date.now()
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

  const headers = {
    'content-type': upstream.headers.get('content-type') || 'application/json',
    'cache-control': 'no-store',
  }
  for (const name of ['x-freecode-request-id', 'x-freecode-trace-id', 'x-should-retry', 'retry-after']) {
    const v = upstream.headers.get(name)
    if (v) headers[name] = v
  }
  res.writeHead(upstream.status, headers)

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
  console.log(`[proxy] POST /v1/messages model=${body.model} conv=${conversation} -> ${upstream.status} (${Date.now() - started}ms)`)
}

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

function handleModels(res) {
  let list = MODEL_LIST
  try {
    const relay = loadRelay()
    if (relay.models.length) {
      list = relay.models.map((m) => ({ id: 'freecode/' + m.id, display_name: m.label }))
    }
  } catch {}
  const created_at = new Date(0).toISOString()
  const data = list.map((m) => ({ type: 'model', id: m.id, display_name: m.display_name, created_at }))
  sendJson(res, 200, { data, has_more: false, first_id: data[0]?.id ?? null, last_id: data.at(-1)?.id ?? null })
}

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

function normalizePath(pathname) {
  let p = pathname.replace(/\/+$/, '') || '/'
  while (p.startsWith('/v1/v1')) p = p.slice(3)
  if (p === '/messages' || p === '/messages/count_tokens' || p === '/models') p = '/v1' + p
  return p
}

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

server.on('error', (e) => {
  if (e.code === 'EADDRINUSE') {
    console.error(`端口 ${PORT} 已被占用，换一个端口: --port <n>`)
  } else {
    console.error('代理启动失败:', e.message)
  }
  process.exit(1)
})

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

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(() => process.exit(0))
    setTimeout(() => process.exit(0), 500).unref()
  })
}
