// freecode-proxy — 把 Anthropic Messages API 请求转发到 freecode 桌面端的本机中继或直连 api.freecode.sh（Go 版）。
//
// 请求链路（默认直连模式）：
//
//	客户端 ──► freecode-proxy ──► https://api.freecode.sh ──► 模型
//
// 直连模式默认开启，不依赖 freecode 桌面端：解密 freecode 的 session.json 复用登录凭据
// （或 --own-login 用独立凭据文件），自己完成 DPoP 签名、机器指纹与令牌刷新，直接调用 api.freecode.sh。
//
// 中继模式（--relay、--direct=false 或 FREECODE_PROXY_DIRECT=0）：
//
//	客户端 ──► freecode-proxy ──► freecode 本机中继 (/v1) ──► 模型
//
// 代理本身不持有凭证：每次转发前从 freecode 的本地配置读取中继地址与 relayKey，
// 注入 Authorization: Bearer <relayKey> 后把请求原样转发，并把响应（含 SSE 流）逐块回写。
//
// 提供的端点：
//
//	POST /v1/messages              转发到中继或直连 api.freecode.sh（流式 SSE 原样透传）
//	POST /v1/messages/count_tokens 本地粗估 input_tokens，不调用上游
//	GET  /v1/models                模型列表（直连模式读 funded-models，中继模式读 freecode 配置）
//	GET  /health                   配置/凭据信息与连通性
//
// 代码组织：本文件只负责参数解析、依赖装配、监听与优雅退出；
// 具体逻辑在 httpclient/（公共 HTTP 客户端）与 internal/（config、model、conversation、media、direct、proxy）。
//
// 用法:
//
//	freecode-proxy.exe [--port 8787] [--host 127.0.0.1] [--model freecode/free] [--relay] [--own-login] [--debug]
//
// 环境变量:
//
//	FREECODE_PROXY_PORT     监听端口（默认 8787）
//	FREECODE_PROXY_HOST     监听地址（默认 127.0.0.1）
//	FREECODE_PROXY_MODEL    强制覆盖请求里的 model
//	FREECODE_PROXY_MEDIA    设为 0 关闭 base64 图片上传改写（默认开启）
//	FREECODE_PROXY_CONFIG   覆盖 freecode 配置文件路径（默认自动定位，仅中继模式）
//	FREECODE_PROXY_DIRECT   设为 0 切回中继模式（默认直连）
//	FREECODE_PROXY_ATTEST   直连模式设为 0 关闭 TPM 设备证明（默认开启）
//	FREECODE_HOME           同 freecode 运行时，覆盖数据根目录
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"freecode-proxy/httpclient"
	"freecode-proxy/internal/config"
	"freecode-proxy/internal/conversation"
	"freecode-proxy/internal/direct"
	"freecode-proxy/internal/proxy"
)

// version 由构建脚本通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

// main 解析命令行参数、装配 Server、监听端口并处理优雅退出。
func main() {
	fs := flag.NewFlagSet("freecode-proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	port := fs.Int("port", atoiOr(envOr("FREECODE_PROXY_PORT", "8787"), 8787), "监听端口（默认 8787，或 FREECODE_PROXY_PORT）")
	host := fs.String("host", envOr("FREECODE_PROXY_HOST", "127.0.0.1"), "监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）")
	modelFlag := fs.String("model", "", "强制覆盖请求里的 model（默认按模型列表透传，未知模型映射为默认模型）")
	directFlag := fs.Bool("direct", directDefault(), "直连模式（默认开启）：不依赖 freecode 桌面端，直接调用 api.freecode.sh；--direct=false 切回中继模式")
	relayFlag := fs.Bool("relay", false, "中继模式：转发到 freecode 桌面端的本机中继（等同 --direct=false）")
	ownLogin := fs.Bool("own-login", false, "直连模式下使用独立凭据文件 ~/.freecode-direct/credentials.json（默认复用 freecode 的 session.json）")
	attestFlag := fs.Bool("attest", envOr("FREECODE_PROXY_ATTEST", "1") != "0", "直连模式下启用 Windows TPM 设备证明（device-attestation）；--attest=false 关闭")
	debug := fs.Bool("debug", false, "直连模式打印调试日志（不含凭据）")
	showVersion := fs.Bool("version", false, "显示版本号")
	fs.Usage = func() {
		fmt.Print(`freecode-proxy — Anthropic Messages API -> 直连 api.freecode.sh（默认）/ freecode 本机中继

用法: freecode-proxy [选项]

选项:
  --port <n>     监听端口（默认 8787，或 FREECODE_PROXY_PORT）
  --host <addr>  监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）
  --model <id>   强制覆盖请求里的 model（默认按模型列表透传，未知模型映射为默认模型）
  --direct       直连模式（默认开启）：不依赖 freecode 桌面端，直接调用 api.freecode.sh；--direct=false 切回中继模式
  --relay        中继模式：转发到 freecode 桌面端的本机中继（等同 --direct=false）
  --own-login    直连模式下使用独立凭据文件 ~/.freecode-direct/credentials.json
  --attest       直连模式下启用 Windows TPM 设备证明（默认开启；--attest=false 关闭）
  --debug        直连模式打印调试日志（不含凭据）
  --version      显示版本号
  -h, --help     显示帮助

端点:
  POST /v1/messages              转发到 freecode 中继或直连 api.freecode.sh（流式 SSE 原样透传）
  POST /v1/messages/count_tokens 本地估算 input_tokens
  GET  /v1/models                列出可用模型
  GET  /health                   查看配置/凭据与连通性
`)
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if *showVersion {
		fmt.Printf("freecode-proxy %s\n", version)
		return
	}

	// 强制模型：命令行参数优先，其次环境变量。
	forceModel := *modelFlag
	if forceModel == "" {
		forceModel = os.Getenv("FREECODE_PROXY_MODEL")
	}
	// 图片改写默认开启，FREECODE_PROXY_MEDIA=0 关闭。
	enableMedia := envOr("FREECODE_PROXY_MEDIA", "1") != "0"
	log.SetFlags(0)

	// 装配依赖：配置加载器、公共 HTTP 客户端、会话存储。
	loader := &config.Loader{}
	srv := &proxy.Server{
		Loader:      loader,
		Client:      httpclient.New(),
		Convs:       conversation.NewStore(),
		ForceModel:  forceModel,
		EnableMedia: enableMedia,
	}
	var directClient *direct.Client
	var attestCtx context.Context
	var attestCancel context.CancelFunc
	if resolveDirectMode(*directFlag, *relayFlag) {
		directClient = direct.New(direct.Options{OwnLogin: *ownLogin, Debug: *debug})
		if err := directClient.Init(); err != nil {
			log.Printf("直连模式初始化失败: %v（需要中继模式请加 --relay）", err)
			os.Exit(1)
		}
		srv.Direct = directClient
		if *attestFlag {
			attestCtx, attestCancel = context.WithCancel(context.Background())
			defer attestCancel()
			go directClient.RunDeviceAttestation(attestCtx)
		}
	}

	// 监听端口；被占用时给出明确提示。
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if strings.Contains(err.Error(), "Only one usage") || strings.Contains(err.Error(), "address already in use") {
			log.Printf("端口 %d 已被占用，换一个端口: --port <n>", *port)
		} else {
			log.Printf("代理启动失败: %v", err)
		}
		os.Exit(1)
	}

	// 只设 ReadHeaderTimeout，不设读写总超时，避免截断长连接上的 SSE 流。
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	// 启动信息：监听地址、配置路径、中继地址与掩码后的 relayKey（直连模式显示凭据来源）。
	fmt.Printf("freecode-proxy 已启动: http://%s\n", addr)
	if directClient != nil {
		fmt.Printf("模式: 直连 api.freecode.sh（不依赖 freecode 桌面端）\n")
		fmt.Printf("凭据来源: %s\n", directClient.CredentialSource())
		if *attestFlag {
			fmt.Printf("设备证明: 已启用（Windows TPM 2.0，启动后约 5 秒开始，之后每 10 分钟轮询）\n")
		} else {
			fmt.Printf("设备证明: 已关闭（--attest=false）\n")
		}
	} else {
		fmt.Printf("配置文件: %s\n", config.Path())
		if r, err := loader.Load(); err == nil {
			masked := "***"
			if len(r.APIKey) > 12 {
				masked = r.APIKey[:6] + "…" + r.APIKey[len(r.APIKey)-4:]
			}
			fmt.Printf("中继地址: %s\n", r.BaseURL)
			fmt.Printf("已读取 relayKey: %s（转发时自动带 Authorization: Bearer <relayKey>）\n", masked)
		} else {
			log.Printf("[warn] %v", err)
		}
	}
	fmt.Println("把其他框架的 Anthropic base URL 指向上面的地址，模型填 freecode/free，API Key 随便填。")

	// 收到 Ctrl+C / SIGTERM 后停止接收新请求，最多等 5 秒让在途请求结束。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		httpSrv.Shutdown(shutdownCtx)
	}()

	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("代理启动失败: %v", err)
		os.Exit(1)
	}
}

// envOr 返回环境变量 key 的值，未设置或为空时返回 def。
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// directDefault 返回直连模式的默认值：默认开启，FREECODE_PROXY_DIRECT=0 时切回中继模式。
func directDefault() bool {
	return envOr("FREECODE_PROXY_DIRECT", "1") != "0"
}

// resolveDirectMode 决定是否启用直连模式：默认开启，--relay 或 --direct=false 切回中继模式。
func resolveDirectMode(directFlag, relayFlag bool) bool {
	return directFlag && !relayFlag
}

// atoiOr 把字符串解析为整数，失败时返回 def。
func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
