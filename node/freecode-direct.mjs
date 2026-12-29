#!/usr/bin/env node
// freecode-direct.mjs — 脱离 freecode 桌面端，直接调用 https://api.freecode.sh/api/workspace/inference/v1/messages
//
// 默认复用 freecode 桌面端的登录凭据（解密 ~/.freecode/native/desktop/session.json），
// 也可以加 --own-login 走独立的 OAuth 设备码登录（凭据存 ~/.freecode-direct/credentials.json）。
//
// 用法:
//   node freecode-direct.mjs whoami
//   node freecode-direct.mjs models
//   node freecode-direct.mjs chat "你好" [--model freecode/free] [--stream] [--max-tokens 512]
//   node freecode-direct.mjs refresh
//   node freecode-direct.mjs login            # 仅 --own-login 模式需要
//   node freecode-direct.mjs logout           # 删除自己的凭据文件（不动 freecode 的 session）
//   node freecode-direct.mjs cred             # 查看当前凭据来源与状态（脱敏）
//
// 全局选项: --own-login  --debug  --json

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import http from 'node:http'
import { once } from 'node:events'
import { execFileSync } from 'node:child_process'
import {
  createHash,
  createDecipheriv,
  createCipheriv,
  randomBytes,
  randomUUID,
  webcrypto,
} from 'node:crypto'

const AUTH_ORIGIN = 'https://auth.freecode.sh'
const API_ORIGIN = 'https://api.freecode.sh'
const CLIENT_ID = 'freecode-cli'
const SCOPE = 'openid profile email offline_access freecode:inference'
const RELEASE_VERSION = '0.1.0-rc.2037'
const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code'
const TOKEN_PATH = '/api/auth/oauth2/token'
const SESSION_PATH = '/api/auth/get-session'
const DEVICE_CODE_PATH = '/api/auth/device/code'
const SERVER_TIME_PATH = '/api/auth/freecode/time'
const SERVER_TIME_HEADER = 'x-freecode-server-time'
const INSTALLATION_HEADER = 'x-freecode-installation'
const MACHINE_IDENTITY_HEADER = 'x-freecode-machine-identity'
const CONVERSATION_HEADER = 'x-freecode-conversation'
const MACHINE_IDENTITY_VERSION = 1
const MAX_MAC_ADDRESSES = 8
const GENERIC_HARDWARE_UUIDS = [
  '03000200040005000006000700080009',
  '00020003000400050006000700080009',
  '123456781234567890abcddeefaabbcc',
]
const INSTALLATION_ID_RE = /^h1_[a-f0-9]{64}$/
const SAFE_CONVERSATION_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/

const argv = process.argv.slice(2)
const FLAGS = {
  ownLogin: argv.includes('--own-login'),
  debug: argv.includes('--debug'),
  json: argv.includes('--json'),
  stream: argv.includes('--stream'),
}
const positional = []
let modelFlag = ''
let maxTokensFlag = 0
let portFlag = 0
let hostFlag = ''
for (let i = 0; i < argv.length; i++) {
  const a = argv[i]
  if (a === '--own-login' || a === '--debug' || a === '--json' || a === '--stream') continue
  if (a === '--model') { modelFlag = argv[++i] || ''; continue }
  if (a.startsWith('--model=')) { modelFlag = a.slice(8); continue }
  if (a === '--max-tokens') { maxTokensFlag = Number(argv[++i] || 0); continue }
  if (a.startsWith('--max-tokens=')) { maxTokensFlag = Number(a.slice(13)); continue }
  if (a === '--port') { portFlag = Number(argv[++i] || 0); continue }
  if (a.startsWith('--port=')) { portFlag = Number(a.slice(7)); continue }
  if (a === '--host') { hostFlag = argv[++i] || ''; continue }
  if (a.startsWith('--host=')) { hostFlag = a.slice(7); continue }
  if (a === '-h' || a === '--help') { printHelp(); process.exit(0) }
  positional.push(a)
}
const command = positional[0] || 'help'

function printHelp() {
  console.log(`freecode-direct — 直接调用 api.freecode.sh（脱离 freecode 桌面端）

用法: node freecode-direct.mjs <命令> [参数] [选项]

命令:
  serve                          启动本机 HTTP 服务，供其他智能体/框架接入（Anthropic Messages API）
  whoami                         查看当前账号（GET /api/auth/get-session）
  models                         查看可用模型（GET /api/workspace/funded-models）
  chat "<prompt>"                发送消息（POST /api/workspace/inference/v1/messages）
  refresh                        强制刷新 access token
  login                          设备码登录（--own-login 模式用）
  logout                         删除自己的凭据文件（不动 freecode 的 session）
  cred                           查看当前凭据来源与状态（脱敏）

选项:
  --port <n>                     serve 监听端口（默认 8787，或 FREECODE_PROXY_PORT）
  --host <addr>                  serve 监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）
  --model <id>                   模型（默认 freecode/free）
  --max-tokens <n>               max_tokens（默认 512）
  --stream                       流式输出 SSE 事件
  --own-login                    使用独立凭据文件 ~/.freecode-direct/credentials.json，不复用 freecode session
  --debug                        打印请求/响应头（token 脱敏）
  --json                         输出原始 JSON

serve 端点:
  POST /v1/messages              转发到 api.freecode.sh（流式 SSE 原样透传）
  POST /v1/messages/count_tokens 本地估算 input_tokens
  GET  /v1/models                模型列表
  GET  /health                   凭据与模型状态`)
}

function debug(...args) {
  if (FLAGS.debug) console.error('[debug]', ...args)
}

function mask(value) {
  if (typeof value !== 'string' || !value) return value
  if (value.length <= 16) return '***'
  return `${value.slice(0, 8)}…${value.slice(-4)} (len=${value.length})`
}

function maskHeaders(headers) {
  const out = {}
  for (const [k, v] of Object.entries(headers)) {
    const key = k.toLowerCase()
    if (key === 'authorization' || key === 'dpop' || key === 'x-api-key') out[k] = mask(String(v))
    else out[k] = v
  }
  return out
}

// ---------- 基础工具 ----------

function b64url(input) {
  return Buffer.from(input).toString('base64url')
}

function sha256b64url(value) {
  return createHash('sha256').update(value).digest('base64url')
}

function stableJson(value) {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${stableJson(value[k])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

function compactObject(value) {
  return Object.fromEntries(
    Object.entries(value).filter(([, item]) => (Array.isArray(item) ? item.length > 0 : Boolean(item))),
  )
}

function cleanSignal(value) {
  const result = typeof value === 'string' ? value.trim().replace(/\s+/g, ' ') : ''
  if (!result) return ''
  if (/^(unknown|none|null|default string|to be filled by o\.e\.m\.?|not specified|not applicable|n\/a|system serial number|system product name|0+)$/i.test(result)) return ''
  return result
}

function hardwareUuid(value) {
  const hex = value.replace(/-/g, '').toLowerCase()
  if (/^([\da-f]{2})\1{15}$/.test(hex)) return ''
  return GENERIC_HARDWARE_UUIDS.includes(hex) ? '' : value
}

function validMac(value) {
  return typeof value === 'string' && !/^00(?::00){5}$/.test(value) && /^[\da-f]{2}(?::[\da-f]{2}){5}$/i.test(value)
}

function number4(value) {
  const result = Number(value)
  return Number.isSafeInteger(result) && result >= 0 ? result : 0
}

function memoryBucket(bytes) {
  return Math.max(1, 2 ** Math.round(Math.log2(Math.max(1, bytes / 2 ** 30))))
}

function cpuManufacturer(model = '') {
  return /apple/i.test(model) ? 'Apple Inc.' : /intel/i.test(model) ? 'Intel' : /amd/i.test(model) ? 'AMD' : ''
}

// ---------- 路径 ----------

function freecodeRoot() {
  const dataRoot = process.env.FREECODE_HOME || path.join(os.homedir(), '.freecode', 'native')
  return process.env.FREECODE_HOME ? dataRoot : path.join(dataRoot, 'desktop')
}

function freecodeSessionPath() {
  return path.join(freecodeRoot(), 'session.json')
}

function localStatePath() {
  const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming')
  return path.join(appData, 'freecode-desktop', 'Local State')
}

function freecodeInstallationPath() {
  const appData = process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming')
  return path.join(appData, 'freecode', 'installation.json')
}

function ownDir() {
  return path.join(os.homedir(), '.freecode-direct')
}

function ownCredentialPath() {
  return path.join(ownDir(), 'credentials.json')
}

function ownInstallationPath() {
  return path.join(ownDir(), 'installation.json')
}

// ---------- DPoP ----------

function normalizePrivateJwk(jwk) {
  if (!jwk || typeof jwk !== 'object') throw new TypeError('invalid_dpop_private_key')
  const kty = String(jwk.kty || '').trim()
  const crv = String(jwk.crv || '').trim()
  const x = String(jwk.x || '').trim()
  const y = String(jwk.y || '').trim()
  const d = String(jwk.d || '').trim()
  if (kty !== 'EC' || crv !== 'P-256') throw new TypeError('invalid_dpop_private_key')
  if (![x, y, d].every((v) => /^[A-Za-z0-9_-]{40,90}$/.test(v))) throw new TypeError('invalid_dpop_private_key')
  return { kty, crv, x, y, d, key_ops: ['sign'], ext: true }
}

async function generateDpopPrivateJwk() {
  const pair = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const jwk = await webcrypto.subtle.exportKey('jwk', pair.privateKey)
  return normalizePrivateJwk(jwk)
}

function normalizeHtu(value) {
  const url = new URL(value)
  if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.hash) {
    throw new TypeError('invalid_dpop_url')
  }
  return `${url.origin}${url.pathname}`
}

let dpopClock = null

function dpopNow() {
  return dpopClock ? dpopClock.timestamp + (Date.now() - dpopClock.receivedAt) : Date.now()
}

function rememberServerTime(response) {
  const ts = response.headers?.get?.(SERVER_TIME_HEADER)
  if (!/^\d{13}$/.test(ts || '')) return false
  dpopClock = { timestamp: Number(ts), receivedAt: Date.now() }
  return true
}

function calibrateFromDate(response) {
  const t = Date.parse(response.headers?.get?.('date') || '')
  if (Number.isFinite(t)) dpopClock = { timestamp: t, receivedAt: Date.now() }
}

async function syncServerTime() {
  try {
    const r = await fetch(AUTH_ORIGIN + SERVER_TIME_PATH, { method: 'HEAD', redirect: 'error' })
    rememberServerTime(r)
  } catch {}
}

async function createDpopProof({ privateJwk, method, url, accessToken }) {
  const key = normalizePrivateJwk(privateJwk)
  const htu = normalizeHtu(url)
  const htm = String(method || 'GET').toUpperCase()
  const publicJwk = { kty: key.kty, crv: key.crv, x: key.x, y: key.y }
  const header = b64url(Buffer.from(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: publicJwk })))
  const payloadValue = { htm, htu, iat: Math.floor(dpopNow() / 1000), jti: randomUUID() }
  if (accessToken) payloadValue.ath = sha256b64url(accessToken)
  const payload = b64url(Buffer.from(JSON.stringify(payloadValue)))
  const signingInput = `${header}.${payload}`
  const privateKey = await webcrypto.subtle.importKey(
    'jwk',
    { kty: key.kty, crv: key.crv, x: key.x, y: key.y, d: key.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  )
  const signature = await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, Buffer.from(signingInput))
  return `${signingInput}.${b64url(Buffer.from(signature))}`
}

// ---------- 机器指纹 / 安装 ID ----------

function runPowerShell(script, env = {}) {
  return execFileSync(
    'powershell.exe',
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', script],
    { encoding: 'utf8', timeout: 20000, windowsHide: true, env: { ...process.env, ...env } },
  )
}

function windowsMachineGuid() {
  try {
    const out = execFileSync('reg.exe', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], {
      encoding: 'utf8',
      timeout: 8000,
      windowsHide: true,
    })
    const m = out.match(/MachineGuid\s+REG_(?:SZ|EXPAND_SZ)\s+(\{?[\da-fA-F]{8}-[\da-fA-F]{4}-[\da-fA-F]{4}-[\da-fA-F]{4}-[\da-fA-F]{12}\}?)/)
    return m ? m[1] : ''
  } catch {
    return ''
  }
}

function windowsSystemInfo() {
  const script =
    '$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue;' +
    '$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue;' +
    '$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue;' +
    '$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1;' +
    '[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores}|ConvertTo-Json -Compress'
  try {
    const out = runPowerShell(script)
    const parsed = JSON.parse(out.trim())
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

async function hardwareSnapshot() {
  const processorList = os.cpus()
  const interfaces = os.networkInterfaces()
  const macAddresses = Object.values(interfaces)
    .flat()
    .filter((entry) => entry && !entry.internal && validMac(entry.mac))
    .map((entry) => entry.mac.toLowerCase())
    .sort()
  let machineId = ''
  let system = { manufacturer: '', model: '', serial: '', uuid: '' }
  let cpu = { manufacturer: '', brand: '', cores: 0, physicalCores: 0 }
  let distro = `${os.type()} ${os.release()}`
  if (process.platform === 'win32') {
    machineId = windowsMachineGuid()
    const info = windowsSystemInfo()
    system = {
      manufacturer: info.Manufacturer,
      model: info.Model,
      serial: info.Serial,
      uuid: info.Uuid,
    }
    cpu = {
      manufacturer: info.CpuManufacturer,
      brand: info.CpuBrand,
      cores: number4(info.Cores),
      physicalCores: number4(info.PhysicalCores),
    }
    distro = `Windows ${os.release()}`
  }
  return {
    machineId,
    system,
    cpu: {
      manufacturer: cpu.manufacturer || cpuManufacturer(processorList[0]?.model),
      brand: cpu.brand || processorList[0]?.model || '',
      cores: cpu.cores || processorList.length,
      physicalCores: cpu.physicalCores || processorList.length,
    },
    os: {
      platform: process.platform,
      distro,
      arch: os.arch(),
      hostname: os.hostname(),
    },
    runtime: {
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      shell: path.basename(process.env.SHELL || process.env.ComSpec || ''),
      cpuCount: processorList.length,
      memoryBucketGiB: memoryBucket(os.totalmem()),
    },
    network: {
      macAddresses,
      interfaceCount: Object.keys(interfaces).length,
    },
  }
}

function normalizeSnapshot(input = {}) {
  const text = (v) => cleanSignal(v)
  const stringList = (values) => [...new Set((Array.isArray(values) ? values : []).map(text).filter(Boolean))].sort()
  return {
    machineId: text(input.machineId),
    system: {
      manufacturer: text(input.system?.manufacturer),
      model: text(input.system?.model),
      serial: text(input.system?.serial),
      uuid: hardwareUuid(text(input.system?.uuid)),
    },
    cpu: {
      manufacturer: text(input.cpu?.manufacturer),
      brand: text(input.cpu?.brand),
      cores: number4(input.cpu?.cores),
      physicalCores: number4(input.cpu?.physicalCores),
    },
    os: {
      platform: text(input.os?.platform),
      distro: text(input.os?.distro),
      arch: text(input.os?.arch),
      hostname: text(input.os?.hostname),
    },
    runtime: {
      nodeVersion: text(input.runtime?.nodeVersion),
      platform: text(input.runtime?.platform),
      arch: text(input.runtime?.arch),
      shell: text(input.runtime?.shell),
      cpuCount: number4(input.runtime?.cpuCount),
      memoryBucketGiB: number4(input.runtime?.memoryBucketGiB),
    },
    network: {
      macAddresses: stringList(input.network?.macAddresses),
      interfaceCount: number4(input.network?.interfaceCount),
    },
  }
}

function componentHash(type, value) {
  if (!value || value === '{}') return undefined
  return sha256b64url(`freecode:machine-component:v${MACHINE_IDENTITY_VERSION}:${type}\0${value}`)
}

function calculateMachineIdentity(snapshot) {
  const strong = [snapshot.machineId, snapshot.system.uuid].filter(Boolean)
  const quality = strong.length > 0 ? 'strong' : snapshot.network.macAddresses.length > 0 ? 'medium' : 'weak'
  const hardwareProfile = 'system_shape'
  const components = compactObject({
    os_machine: componentHash('os_machine', snapshot.machineId),
    hardware_uuid: componentHash('hardware_uuid', snapshot.system.uuid),
    hardware_serial: componentHash('hardware_serial', snapshot.system.serial),
    hostname: componentHash('hostname', snapshot.os.hostname),
    [hardwareProfile]: componentHash(
      hardwareProfile,
      stableJson({
        manufacturer: snapshot.system.manufacturer,
        model: snapshot.system.model,
        cpu: snapshot.cpu,
        platform: snapshot.os.platform,
        distro: snapshot.os.distro,
        arch: snapshot.os.arch,
        memoryBucketGiB: snapshot.runtime.memoryBucketGiB,
      }),
    ),
    mac: snapshot.network.macAddresses.slice(0, MAX_MAC_ADDRESSES).map((value) => componentHash('mac', value)),
  })
  return {
    version: MACHINE_IDENTITY_VERSION,
    fingerprint: sha256b64url(`freecode:machine-fingerprint:v${MACHINE_IDENTITY_VERSION}\0${stableJson(snapshot)}`),
    quality,
    components,
  }
}

function encodeMachineIdentity(identity) {
  const payload = { v: identity.version, f: identity.fingerprint, q: identity.quality, c: identity.components }
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')
}

let cachedMachineIdentityHeader = null

async function machineIdentityHeader() {
  if (cachedMachineIdentityHeader) return cachedMachineIdentityHeader
  const snapshot = normalizeSnapshot(await hardwareSnapshot())
  const identity = calculateMachineIdentity(snapshot)
  cachedMachineIdentityHeader = encodeMachineIdentity(identity)
  debug('machine identity quality:', identity.quality, 'components:', Object.keys(identity.components).join(','))
  return cachedMachineIdentityHeader
}

let cachedInstallationId = null

function installationId() {
  if (cachedInstallationId) return cachedInstallationId
  for (const file of [freecodeInstallationPath(), ownInstallationPath()]) {
    try {
      const value = JSON.parse(fs.readFileSync(file, 'utf8'))
      if (value?.version === 1 && INSTALLATION_ID_RE.test(value.installationId || '')) {
        cachedInstallationId = value.installationId
        return cachedInstallationId
      }
    } catch {}
  }
  const id = `h1_${createHash('sha256').update(randomUUID()).digest('hex')}`
  try {
    fs.mkdirSync(ownDir(), { recursive: true, mode: 0o700 })
    fs.writeFileSync(ownInstallationPath(), JSON.stringify({ version: 1, installationId: id }), { mode: 0o600 })
  } catch {}
  cachedInstallationId = id
  return cachedInstallationId
}

function clientHeaders() {
  return {
    'user-agent': `FreeCode/${RELEASE_VERSION}`,
    'x-freecode-version': RELEASE_VERSION,
    'x-freecode-platform': process.platform,
    'x-freecode-device-label': 'Freecode desktop',
  }
}

async function identityHeaders() {
  return {
    ...clientHeaders(),
    [INSTALLATION_HEADER]: installationId(),
    [MACHINE_IDENTITY_HEADER]: await machineIdentityHeader(),
  }
}

// ---------- 凭据：复用 freecode session（OSCrypt）或自己的凭据文件 ----------

let oscryptKeyCache = null

function getOscryptKey() {
  if (oscryptKeyCache) return oscryptKeyCache
  const state = JSON.parse(fs.readFileSync(localStatePath(), 'utf8'))
  const encryptedKey = state?.os_crypt?.encrypted_key
  if (typeof encryptedKey !== 'string' || !encryptedKey) throw new Error('Local State 里没有 os_crypt.encrypted_key')
  const raw = Buffer.from(encryptedKey, 'base64')
  if (raw.subarray(0, 5).toString('latin1') !== 'DPAPI') throw new Error('os_crypt.encrypted_key 不是 DPAPI 格式')
  const blob = raw.subarray(5).toString('base64')
  const script =
    'Add-Type -AssemblyName System.Security;' +
    '$b=[Convert]::FromBase64String($env:FC_DPAPI_BLOB);' +
    '$p=[System.Security.Cryptography.ProtectedData]::Unprotect($b,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);' +
    '[Convert]::ToBase64String($p)'
  const out = runPowerShell(script, { FC_DPAPI_BLOB: blob }).trim()
  const key = Buffer.from(out, 'base64')
  if (key.length !== 32) throw new Error('DPAPI 解出的 AES 密钥长度不是 32')
  oscryptKeyCache = key
  return key
}

function decryptFreecodeSession() {
  const file = freecodeSessionPath()
  const session = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (typeof session?.protectedSessionToken !== 'string') throw new Error('session.json 里没有 protectedSessionToken')
  const raw = Buffer.from(session.protectedSessionToken, 'base64')
  if (raw.subarray(0, 3).toString('latin1') !== 'v10') throw new Error('session.json 不是 v10 (OSCrypt) 格式')
  const key = getOscryptKey()
  const nonce = raw.subarray(3, 15)
  const ct = raw.subarray(15, raw.length - 16)
  const tag = raw.subarray(raw.length - 16)
  const decipher = createDecipheriv('aes-256-gcm', key, nonce)
  decipher.setAuthTag(tag)
  const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8')
  if (!plain.startsWith('fcv3:')) throw new Error('凭据明文前缀不是 fcv3:')
  const obj = JSON.parse(plain.slice(5))
  if (typeof obj?.refreshToken !== 'string' || !obj.refreshToken) throw new Error('凭据里没有 refreshToken')
  const dpopPrivateJwk = normalizePrivateJwk(obj.dpopPrivateJwk)
  return { mode: 'freecode', refreshToken: obj.refreshToken, dpopPrivateJwk }
}

function encryptFreecodeSession(credential) {
  const key = getOscryptKey()
  const plain = `fcv3:${JSON.stringify({ refreshToken: credential.refreshToken, dpopPrivateJwk: credential.dpopPrivateJwk })}`
  const nonce = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, nonce)
  const ct = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([Buffer.from('v10', 'latin1'), nonce, ct, tag]).toString('base64')
}

function writeFreecodeSession(credential) {
  const file = freecodeSessionPath()
  const current = JSON.parse(fs.readFileSync(file, 'utf8'))
  const next = {
    ...current,
    version: current.version ?? 3,
    protection: current.protection ?? 'electron-safe-storage',
    protectedSessionToken: encryptFreecodeSession(credential),
  }
  const tmp = `${file}.${randomUUID()}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(next), { mode: 0o600 })
  fs.renameSync(tmp, file)
}

function readOwnCredential() {
  const file = ownCredentialPath()
  const value = JSON.parse(fs.readFileSync(file, 'utf8'))
  if (typeof value?.refreshToken !== 'string' || !value.refreshToken) throw new Error('凭据文件里没有 refreshToken')
  return {
    mode: 'own',
    refreshToken: value.refreshToken,
    dpopPrivateJwk: normalizePrivateJwk(value.dpopPrivateJwk),
    user: value.user,
  }
}

function writeOwnCredential(credential) {
  fs.mkdirSync(ownDir(), { recursive: true, mode: 0o700 })
  const value = {
    refreshToken: credential.refreshToken,
    dpopPrivateJwk: credential.dpopPrivateJwk,
    ...(credential.user ? { user: credential.user } : {}),
    savedAt: new Date().toISOString(),
  }
  const file = ownCredentialPath()
  const tmp = `${file}.${randomUUID()}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 })
  fs.renameSync(tmp, file)
}

function loadCredential() {
  if (FLAGS.ownLogin) {
    try {
      return readOwnCredential()
    } catch (e) {
      throw new Error(`读取自己的凭据失败: ${e.message}（先运行 node freecode-direct.mjs login --own-login）`)
    }
  }
  if (fs.existsSync(freecodeSessionPath())) {
    try {
      return decryptFreecodeSession()
    } catch (e) {
      debug('解密 freecode session 失败:', e.message)
    }
  }
  if (fs.existsSync(ownCredentialPath())) return readOwnCredential()
  throw new Error('没有可用凭据：请先启动 freecode 登录，或运行 node freecode-direct.mjs login --own-login')
}

function saveCredential(credential) {
  if (credential.mode === 'freecode') writeFreecodeSession(credential)
  else writeOwnCredential(credential)
}

// ---------- 令牌刷新 ----------

let tokenCache = null
let currentCredential = null

async function refreshTokens(credential) {
  if (credential.mode === 'freecode') {
    try {
      const latest = decryptFreecodeSession()
      if (latest.refreshToken !== credential.refreshToken) {
        credential.refreshToken = latest.refreshToken
        credential.dpopPrivateJwk = latest.dpopPrivateJwk
        debug('检测到 freecode 已轮换 refresh token，使用最新凭据')
      }
    } catch (e) {
      debug('重读 freecode session 失败，继续使用内存凭据:', e.message)
    }
  }
  if (!dpopClock) await syncServerTime()
  const url = AUTH_ORIGIN + TOKEN_PATH
  const form = new URLSearchParams({
    grant_type: 'refresh_token',
    refresh_token: credential.refreshToken,
    client_id: CLIENT_ID,
  }).toString()
  const doRequest = async () => {
    const proof = await createDpopProof({
      privateJwk: credential.dpopPrivateJwk,
      method: 'POST',
      url,
      accessToken: undefined,
    })
    const headers = {
      accept: 'application/json',
      'content-type': 'application/x-www-form-urlencoded',
      ...(await identityHeaders()),
      dpop: proof,
    }
    debug('POST', url, maskHeaders(headers))
    const response = await fetch(url, { method: 'POST', headers, body: form, redirect: 'error' })
    const text = await response.text()
    let body
    try { body = JSON.parse(text) } catch {}
    return { response, body, text }
  }
  let { response, body, text } = await doRequest()
  if (response.status === 400 && body?.error === 'invalid_dpop_proof' && body?.dpop_reason === 'clock_skew' && rememberServerTime(response)) {
    ;({ response, body, text } = await doRequest())
  }
  if (!response.ok) {
    if (response.status === 401) calibrateFromDate(response)
    throw new Error(`刷新令牌失败: HTTP ${response.status} ${text.slice(0, 300)}`)
  }
  const accessToken = typeof body?.access_token === 'string' ? body.access_token : ''
  const expiresIn = Number(body?.expires_in)
  if (!accessToken || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new Error(`刷新令牌响应无效: ${text.slice(0, 300)}`)
  }
  const rotated = typeof body?.refresh_token === 'string' && body.refresh_token ? body.refresh_token : ''
  if (rotated && rotated !== credential.refreshToken) {
    credential.refreshToken = rotated
    saveCredential(credential)
    debug('refresh token 已轮换并回写')
  }
  tokenCache = {
    accessToken,
    expiresAtMs: Date.now() + expiresIn * 1000,
    refreshToken: credential.refreshToken,
    dpopPrivateJwk: credential.dpopPrivateJwk,
  }
  return accessToken
}

async function getAccessToken(credential, { force = false } = {}) {
  if (
    !force &&
    tokenCache &&
    tokenCache.refreshToken === credential.refreshToken &&
    Date.now() < tokenCache.expiresAtMs - 60000
  ) {
    return tokenCache.accessToken
  }
  return refreshTokens(credential)
}

// ---------- API 请求 ----------

async function apiRequest(pathname, { method = 'GET', body, rawBody, contentType, headers = {}, retry = true, signal } = {}) {
  const credential = currentCredential || (currentCredential = loadCredential())
  const url = API_ORIGIN + pathname
  const doFetch = async (accessToken) => {
    const proof = await createDpopProof({
      privateJwk: credential.dpopPrivateJwk,
      method,
      url,
      accessToken,
    })
    const requestHeaders = {
      accept: 'application/json',
      ...(await identityHeaders()),
      authorization: `DPoP ${accessToken}`,
      dpop: proof,
      ...(body !== undefined
        ? { 'content-type': 'application/json' }
        : rawBody !== undefined
          ? { 'content-type': contentType || 'application/octet-stream' }
          : {}),
      ...headers,
    }
    debug(method, url, maskHeaders(requestHeaders))
    const response = await fetch(url, {
      method,
      headers: requestHeaders,
      body: body !== undefined ? JSON.stringify(body) : rawBody !== undefined ? rawBody : undefined,
      redirect: 'error',
      signal,
    })
    debug('->', response.status, response.headers.get('content-type') || '')
    return response
  }
  let accessToken = await getAccessToken(credential)
  let response = await doFetch(accessToken)
  if (response.status === 401 && retry) {
    await response.body?.cancel()
    accessToken = await getAccessToken(credential, { force: true })
    response = await doFetch(accessToken)
  }
  return response
}

async function readError(response) {
  const text = await response.text().catch(() => '')
  return `HTTP ${response.status} ${text.slice(0, 500)}`
}

// ---------- 命令 ----------

async function cmdWhoami() {
  const credential = currentCredential = loadCredential()
  const response = await apiRequest(SESSION_PATH)
  if (!response.ok) throw new Error(`get-session 失败: ${await readError(response)}`)
  const body = await response.json()
  const user = body?.user
  const session = body?.session
  if (FLAGS.json) return console.log(JSON.stringify(body, null, 2))
  console.log(`凭据来源: ${credential.mode === 'freecode' ? 'freecode session.json' : ownCredentialPath()}`)
  console.log(`用户: ${user?.name || ''} <${user?.email || ''}>`)
  console.log(`用户 ID: ${user?.id || ''}`)
  if (session?.expiresAt) console.log(`会话过期: ${session.expiresAt}`)
}

async function cmdModels() {
  const response = await apiRequest('/api/workspace/funded-models', {
    headers: { 'x-freecode-ember-fallback-v1': '1' },
  })
  if (!response.ok) throw new Error(`funded-models 失败: ${await readError(response)}`)
  const body = await response.json()
  if (FLAGS.json) return console.log(JSON.stringify(body, null, 2))
  console.log(`默认模型: ${body?.defaultModel || ''}`)
  for (const m of body?.models || []) {
    console.log(`- ${m.id}  ${m.label || ''}${m.freeForNewChatsUntil ? `  (freeForNewChatsUntil: ${m.freeForNewChatsUntil})` : ''}`)
  }
}

function newConversationId() {
  return `ses_${randomUUID().replaceAll('-', '')}`
}

async function cmdChat() {
  const prompt = positional[1]
  if (!prompt) throw new Error('用法: node freecode-direct.mjs chat "<prompt>" [--model freecode/free] [--stream] [--max-tokens 512]')
  const model = modelFlag || 'freecode/free'
  const maxTokens = maxTokensFlag > 0 ? maxTokensFlag : 512
  const conversation = newConversationId()
  const body = {
    model,
    max_tokens: maxTokens,
    messages: [{ role: 'user', content: prompt }],
    ...(FLAGS.stream ? { stream: true } : {}),
  }
  const headers = {
    [CONVERSATION_HEADER]: conversation,
    'x-freecode-conversation-created-at': String(Date.now()),
    'x-freecode-surface': 'desktop',
    'x-freecode-desktop-funded-catalog': '1',
  }
  const response = await apiRequest('/api/workspace/inference/v1/messages', { method: 'POST', body, headers })
  if (!response.ok) throw new Error(`messages 失败: ${await readError(response)}`)
  const contentType = response.headers.get('content-type') || ''
  if (FLAGS.stream && /^text\/event-stream/i.test(contentType) && response.body) {
    const reader = response.body.getReader()
    const decoder = new TextDecoder()
    let buffer = ''
    let text = ''
    const handleFrame = (frame) => {
      const lines = frame.split(/\r?\n/)
      let event = ''
      let data = ''
      for (const line of lines) {
        if (line.startsWith('event:')) event = line.slice(6).trim()
        else if (line.startsWith('data:')) data += line.slice(5).trim()
      }
      if (!data) return
      let parsed
      try { parsed = JSON.parse(data) } catch { return }
      const type = parsed?.type || event
      if (type === 'content_block_delta') {
        const delta = parsed.delta || {}
        if (delta.type === 'text_delta') {
          text += delta.text || ''
          process.stdout.write(delta.text || '')
        } else if (delta.type === 'thinking_delta') {
          debug('thinking:', delta.thinking)
        } else if (delta.type === 'input_json_delta') {
          debug('tool input delta:', delta.partial_json)
        }
      } else if (type === 'content_block_start') {
        debug('content_block_start:', parsed.content_block?.type)
      } else if (type === 'message_start') {
        debug('message_start:', parsed.message?.id, parsed.message?.model)
      } else if (type === 'message_delta') {
        debug('message_delta:', JSON.stringify(parsed.delta || {}), JSON.stringify(parsed.usage || {}))
      } else if (type === 'message_stop') {
        debug('message_stop')
      } else if (type === 'error') {
        console.error('\n[stream error]', JSON.stringify(parsed.error || parsed))
      }
    }
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      let idx
      while ((idx = buffer.search(/\r?\n\r?\n/)) !== -1) {
        const match = buffer.match(/\r?\n\r?\n/)
        const frame = buffer.slice(0, idx)
        buffer = buffer.slice(idx + match[0].length)
        handleFrame(frame)
      }
    }
    if (buffer.trim()) handleFrame(buffer)
    process.stdout.write('\n')
    if (!text) console.log('(无文本输出)')
    return
  }
  const text = await response.text()
  if (FLAGS.json) return console.log(text)
  let parsed
  try { parsed = JSON.parse(text) } catch { return console.log(text) }
  if (parsed?.type === 'error') {
    console.error(`错误: ${parsed.error?.type || ''} ${parsed.error?.code || ''} ${parsed.error?.message || ''}`)
    process.exitCode = 1
    return
  }
  const blocks = Array.isArray(parsed?.content) ? parsed.content : []
  for (const block of blocks) {
    if (block?.type === 'text') console.log(block.text || '')
    else if (block?.type === 'thinking') debug('thinking:', block.thinking)
    else if (block?.type === 'tool_use') console.log(`[tool_use] ${block.name} ${JSON.stringify(block.input)}`)
  }
  if (parsed?.usage) debug('usage:', JSON.stringify(parsed.usage))
  debug('stop_reason:', parsed?.stop_reason, 'model:', parsed?.model)
}

async function cmdRefresh() {
  const credential = currentCredential = loadCredential()
  const token = await refreshTokens(credential)
  console.log(`刷新成功: access_token=${mask(token)} 过期时间=${new Date(tokenCache.expiresAtMs).toISOString()}`)
  console.log(`凭据来源: ${credential.mode === 'freecode' ? 'freecode session.json（已回写轮换后的 refresh token）' : ownCredentialPath()}`)
}

async function cmdCred() {
  const credential = loadCredential()
  console.log(`凭据来源: ${credential.mode === 'freecode' ? freecodeSessionPath() : ownCredentialPath()}`)
  console.log(`refreshToken: ${mask(credential.refreshToken)}`)
  console.log(`dpop 公钥 x: ${credential.dpopPrivateJwk.x.slice(0, 12)}…`)
  if (credential.user) console.log(`用户: ${credential.user.name || ''} <${credential.user.email || ''}>`)
}

async function cmdLogin() {
  if (!FLAGS.ownLogin) {
    console.log('默认模式复用 freecode 的 session.json，不需要 login。')
    console.log('如果要使用独立凭据，请运行: node freecode-direct.mjs login --own-login')
    return
  }
  const dpopPrivateJwk = await generateDpopPrivateJwk()
  const startHeaders = {
    accept: 'application/json',
    'content-type': 'application/json',
    ...(await identityHeaders()),
  }
  debug('POST', AUTH_ORIGIN + DEVICE_CODE_PATH, maskHeaders(startHeaders))
  const startRes = await fetch(AUTH_ORIGIN + DEVICE_CODE_PATH, {
    method: 'POST',
    headers: startHeaders,
    body: JSON.stringify({ client_id: CLIENT_ID, scope: SCOPE, resource: API_ORIGIN }),
    redirect: 'error',
  })
  const startBody = await startRes.json().catch(() => ({}))
  if (!startRes.ok) throw new Error(`device/code 失败: HTTP ${startRes.status} ${JSON.stringify(startBody).slice(0, 300)}`)
  const deviceCode = startBody.device_code
  const userCode = startBody.user_code
  const verificationUri = startBody.verification_uri
  const verificationUriComplete = startBody.verification_uri_complete
  const intervalSeconds = Number(startBody.interval) || 5
  const expiresIn = Number(startBody.expires_in) || 600
  if (!deviceCode || !userCode || !verificationUri) throw new Error('device/code 响应缺少字段')
  console.log(`打开链接: ${verificationUriComplete || verificationUri}`)
  console.log(`输入代码: ${userCode}`)
  console.log(`等待授权（${expiresIn}s 内有效）...`)
  const deadline = Date.now() + expiresIn * 1000
  let waitSeconds = intervalSeconds
  for (;;) {
    if (Date.now() > deadline) throw new Error('设备码已过期，请重新运行 login')
    await new Promise((r) => setTimeout(r, waitSeconds * 1000))
    const proof = await createDpopProof({ privateJwk: dpopPrivateJwk, method: 'POST', url: AUTH_ORIGIN + TOKEN_PATH })
    const headers = {
      accept: 'application/json',
      'content-type': 'application/x-www-form-urlencoded',
      ...(await identityHeaders()),
      dpop: proof,
    }
    debug('POST', AUTH_ORIGIN + TOKEN_PATH, maskHeaders(headers))
    const res = await fetch(AUTH_ORIGIN + TOKEN_PATH, {
      method: 'POST',
      headers,
      body: new URLSearchParams({ grant_type: DEVICE_GRANT, device_code: deviceCode, client_id: CLIENT_ID }).toString(),
      redirect: 'error',
    })
    const body = await res.json().catch(() => ({}))
    if (!res.ok) {
      const code = String(body?.error || '').toLowerCase()
      if (code === 'authorization_pending') continue
      if (code === 'slow_down') { waitSeconds = 10; continue }
      if (code === 'access_denied') throw new Error('授权被拒绝')
      if (code === 'expired_token' || code === 'invalid_grant') throw new Error('设备码已过期，请重新运行 login')
      throw new Error(`token 失败: HTTP ${res.status} ${JSON.stringify(body).slice(0, 300)}`)
    }
    const accessToken = body.access_token
    const refreshToken = body.refresh_token
    if (!accessToken || !refreshToken) throw new Error('token 响应缺少 access_token / refresh_token')
    const credential = { mode: 'own', refreshToken, dpopPrivateJwk }
    currentCredential = credential
    tokenCache = {
      accessToken,
      expiresAtMs: Date.now() + (Number(body.expires_in) || 3600) * 1000,
      refreshToken,
      dpopPrivateJwk,
    }
    const sessionRes = await apiRequest(SESSION_PATH, { retry: false })
    if (sessionRes.ok) {
      const sessionBody = await sessionRes.json().catch(() => ({}))
      const user = sessionBody?.user
      if (user) credential.user = { id: user.id, name: user.name, email: user.email }
    }
    writeOwnCredential(credential)
    console.log(`登录成功: ${credential.user?.name || ''} <${credential.user?.email || ''}>`)
    console.log(`凭据已保存: ${ownCredentialPath()}`)
    return
  }
}

function cmdLogout() {
  try {
    fs.rmSync(ownCredentialPath(), { force: true })
    console.log(`已删除 ${ownCredentialPath()}（freecode 的 session.json 未改动）`)
  } catch (e) {
    console.log(`删除失败: ${e.message}`)
  }
}

// ---------- serve：供其他智能体接入的本机 HTTP 服务 ----------

const DEFAULT_MODEL = 'freecode/free'
let modelsCache = { at: 0, models: [] }
const conversationCreatedAt = new Map()

function normalizeServePath(pathname) {
  let p = pathname.replace(/\/+$/, '') || '/'
  while (p.startsWith('/v1/v1')) p = p.slice(3)
  if (p === '/messages' || p === '/messages/count_tokens' || p === '/models') p = '/v1' + p
  return p
}

async function fetchFundedModels() {
  if (Date.now() - modelsCache.at < 60000 && modelsCache.models.length) return modelsCache.models
  try {
    const response = await apiRequest('/api/workspace/funded-models', {
      headers: { 'x-freecode-ember-fallback-v1': '1' },
    })
    if (response.ok) {
      const body = await response.json()
      const models = (body?.models || [])
        .filter((m) => typeof m?.id === 'string' && m.id)
        .map((m) => ({ id: m.id, label: typeof m.label === 'string' && m.label ? m.label : m.id }))
      if (models.length) {
        modelsCache = { at: Date.now(), models }
        return models
      }
    } else {
      await response.body?.cancel()
    }
  } catch (e) {
    debug('funded-models 获取失败:', e.message)
  }
  return modelsCache.models.length ? modelsCache.models : [{ id: 'free', label: 'DeepSeek 4.1 Flash 12-14' }]
}

function conversationFor(req, body) {
  const supplied = req.headers['x-freecode-conversation'] || req.headers['x-session-id'] || req.headers['x-conversation-id']
  if (typeof supplied === 'string' && SAFE_CONVERSATION_ID.test(supplied)) return supplied
  const first = Array.isArray(body?.messages) ? body.messages.find((m) => m?.role === 'user') : undefined
  const seed = JSON.stringify(first?.content ?? first ?? '') + '|' + JSON.stringify(body?.system ?? '').slice(0, 2000)
  return 'ses_' + createHash('sha256').update(seed).digest('hex').slice(0, 32)
}

function conversationCreatedAtFor(id) {
  let t = conversationCreatedAt.get(id)
  if (!t) {
    t = Date.now()
    conversationCreatedAt.set(id, t)
    if (conversationCreatedAt.size > 500) conversationCreatedAt.delete(conversationCreatedAt.keys().next().value)
  }
  return t
}

async function uploadModelMedia(conversation, bytes, mime, signal) {
  const digest = createHash('sha256').update(bytes).digest('hex')
  const pathname = `/api/workspace/native-model-media?sha256=${digest}`
  const headers = { [CONVERSATION_HEADER]: conversation }
  const head = await apiRequest(pathname, { method: 'HEAD', headers, signal })
  if (head.ok) {
    const location = head.headers.get('location')
    await head.body?.cancel()
    return location && location.startsWith('https://') ? location : null
  }
  await head.body?.cancel()
  if (head.status !== 404) return null
  const put = await apiRequest(pathname, { method: 'PUT', rawBody: bytes, contentType: mime, headers, signal })
  if (!put.ok) {
    await put.body?.cancel()
    return null
  }
  const json = await put.json().catch(() => null)
  return typeof json?.url === 'string' && json.url.startsWith('https://') ? json.url : null
}

async function rewriteImages(conversation, body, signal) {
  if (!Array.isArray(body?.messages)) return
  for (const msg of body.messages) {
    if (!Array.isArray(msg?.content)) continue
    for (const block of msg.content) {
      if (block?.type !== 'image' || block?.source?.type !== 'base64') continue
      const mime = block.source.media_type
      if (!/^image\/(png|jpeg|webp|gif)$/.test(mime || '')) continue
      const bytes = Buffer.from(block.source.data || '', 'base64')
      if (!bytes.length || bytes.length > 8 * 1024 * 1024) continue
      try {
        const url = await uploadModelMedia(conversation, bytes, mime, signal)
        if (url) block.source = { type: 'url', url }
      } catch (e) {
        debug('图片上传失败，保留 base64:', e.message)
      }
    }
  }
}

function sendServeJson(res, status, value) {
  if (res.headersSent) return res.end()
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
  res.end(JSON.stringify(value))
}

function sendServeError(res, status, type, message) {
  sendServeJson(res, status, { type: 'error', error: { type, message } })
}

async function readServeBody(req) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > 16 * 1024 * 1024) throw Object.assign(new Error('request_too_large'), { status: 413 })
    chunks.push(chunk)
  }
  return Buffer.concat(chunks)
}

async function handleServeMessages(req, res) {
  const controller = new AbortController()
  res.on('close', () => {
    if (!res.writableEnded) controller.abort()
  })
  let body
  try {
    const raw = await readServeBody(req)
    body = JSON.parse(raw.toString('utf8'))
  } catch (e) {
    return sendServeError(
      res,
      e.status === 413 ? 413 : 400,
      'invalid_request_error',
      e.status === 413 ? '请求体超过 16MB 限制' : '请求体不是合法 JSON',
    )
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return sendServeError(res, 400, 'invalid_request_error', '请求体必须是 JSON 对象')
  }
  const models = await fetchFundedModels()
  const known = new Set(['free', 'freecode/free'])
  for (const m of models) {
    known.add(m.id)
    known.add('freecode/' + m.id)
  }
  if (modelFlag) body.model = modelFlag
  else if (typeof body.model !== 'string' || !body.model) body.model = DEFAULT_MODEL
  else if (!known.has(body.model)) {
    console.log(`[model] ${body.model} -> ${DEFAULT_MODEL}`)
    body.model = DEFAULT_MODEL
  }
  if (body.max_tokens === undefined) body.max_tokens = 8192
  const conversation = conversationFor(req, body)
  const createdAt = conversationCreatedAtFor(conversation)
  await rewriteImages(conversation, body, controller.signal)
  const headers = {
    [CONVERSATION_HEADER]: conversation,
    'x-freecode-conversation-created-at': String(createdAt),
    'x-freecode-surface': 'desktop',
    'x-freecode-desktop-funded-catalog': '1',
  }
  const started = Date.now()
  let upstream
  try {
    upstream = await apiRequest('/api/workspace/inference/v1/messages', {
      method: 'POST',
      body,
      headers,
      signal: controller.signal,
    })
  } catch (e) {
    if (controller.signal.aborted) return
    console.warn(`[proxy] 上游请求失败: ${e.message}`)
    return sendServeError(res, 502, 'api_error', `上游请求失败: ${e.message}`)
  }
  const replyHeaders = {
    'content-type': upstream.headers.get('content-type') || 'application/json',
    'cache-control': 'no-store',
  }
  for (const name of ['x-freecode-request-id', 'x-freecode-trace-id', 'x-should-retry', 'retry-after']) {
    const v = upstream.headers.get(name)
    if (v) replyHeaders[name] = v
  }
  res.writeHead(upstream.status, replyHeaders)
  if (upstream.body) {
    try {
      for await (const chunk of upstream.body) {
        if (!res.write(chunk)) await once(res, 'drain')
      }
    } catch (e) {
      if (!controller.signal.aborted) console.warn(`[proxy] 流中断: ${e.message}`)
    }
  }
  res.end()
  console.log(`[proxy] POST /v1/messages model=${body.model} conv=${conversation} -> ${upstream.status} (${Date.now() - started}ms)`)
}

async function handleServeCountTokens(req, res) {
  try {
    const raw = await readServeBody(req)
    const body = JSON.parse(raw.toString('utf8'))
    sendServeJson(res, 200, { input_tokens: Math.max(1, Math.ceil(JSON.stringify(body).length / 4)) })
  } catch (e) {
    sendServeError(res, e.status === 413 ? 413 : 400, 'invalid_request_error', '请求体不是合法 JSON')
  }
}

async function handleServeModels(res) {
  const models = await fetchFundedModels()
  const created_at = new Date(0).toISOString()
  const data = models.map((m) => ({ type: 'model', id: 'freecode/' + m.id, display_name: m.label, created_at }))
  sendServeJson(res, 200, { data, has_more: false, first_id: data[0]?.id ?? null, last_id: data.at(-1)?.id ?? null })
}

async function handleServeHealth(res) {
  const info = {
    ok: true,
    credential: currentCredential?.mode || null,
    tokenCached: Boolean(tokenCache),
    tokenExpiresAt: tokenCache ? new Date(tokenCache.expiresAtMs).toISOString() : null,
    models: [],
    error: null,
  }
  try {
    const models = await fetchFundedModels()
    info.models = models.map((m) => 'freecode/' + m.id)
  } catch (e) {
    info.error = e.message
  }
  sendServeJson(res, info.ok ? 200 : 503, info)
}

async function cmdServe() {
  const host = hostFlag || process.env.FREECODE_PROXY_HOST || '127.0.0.1'
  const port = Number(portFlag || process.env.FREECODE_PROXY_PORT || 8787)
  currentCredential = loadCredential()
  await machineIdentityHeader()
  const server = http.createServer(async (req, res) => {
    const pathname = normalizeServePath(new URL(req.url || '/', 'http://127.0.0.1').pathname)
    try {
      if (req.method === 'POST' && pathname === '/v1/messages') return await handleServeMessages(req, res)
      if (req.method === 'POST' && pathname === '/v1/messages/count_tokens') return await handleServeCountTokens(req, res)
      if (req.method === 'GET' && pathname === '/v1/models') return await handleServeModels(res)
      if (req.method === 'GET' && pathname === '/health') return await handleServeHealth(res)
      sendServeError(res, 404, 'not_found_error', `未知路由: ${req.method} ${pathname}`)
    } catch (e) {
      console.error('[proxy] 未处理错误:', e)
      sendServeError(res, 500, 'api_error', e?.message || 'internal error')
    }
  })
  server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') console.error(`端口 ${port} 已被占用，换一个端口: --port <n>`)
    else console.error('服务启动失败:', e.message)
    process.exit(1)
  })
  server.listen(port, host, () => {
    console.log(`freecode-direct serve 已启动: http://${host}:${port}`)
    console.log(`凭据来源: ${currentCredential.mode === 'freecode' ? freecodeSessionPath() : ownCredentialPath()}`)
    console.log('把其他智能体的 Anthropic base URL 指向上面的地址，模型填 freecode/free，API Key 随便填。')
  })
  for (const sig of ['SIGINT', 'SIGTERM']) {
    process.on(sig, () => {
      server.close(() => process.exit(0))
      setTimeout(() => process.exit(0), 500).unref()
    })
  }
}

async function main() {
  switch (command) {
    case 'serve': return cmdServe()
    case 'whoami': return cmdWhoami()
    case 'models': return cmdModels()
    case 'chat': return cmdChat()
    case 'refresh': return cmdRefresh()
    case 'cred': return cmdCred()
    case 'login': return cmdLogin()
    case 'logout': return cmdLogout()
    case 'help': printHelp(); return
    default: throw new Error(`未知命令: ${command}（运行 node freecode-direct.mjs --help 查看用法）`)
  }
}

main().catch((error) => {
  console.error(`错误: ${error?.message || error}`)
  process.exitCode = 1
})
