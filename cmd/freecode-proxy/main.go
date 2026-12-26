// freecode-proxy — 把 Anthropic Messages API 请求转发到 freecode 桌面端的本机中继（Go 版）。
//
// 请求链路：
//
//	客户端 ──► freecode-proxy ──► freecode 本机中继 (/v1) ──► 模型
//
// 代理本身不持有凭证：每次转发前从 freecode 的本地配置读取中继地址与 relayKey，
// 注入 Authorization: Bearer <relayKey> 后把请求原样转发，并把响应（含 SSE 流）逐块回写。
//
// 提供的端点：
//
//	POST /v1/messages              转发到中继（流式 SSE 原样透传）
//	POST /v1/messages/count_tokens 本地粗估 input_tokens，不调用上游
//	GET  /v1/models                模型列表（优先读 freecode 配置，读不到用内置列表）
//	GET  /health                   配置路径、中继信息与连通性
//
// 代码组织：本文件只负责参数解析、依赖装配、监听与优雅退出；
// 具体逻辑在 httpclient/（公共 HTTP 客户端）与 internal/（config、model、conversation、media、proxy）。
//
// 用法:
//
//	freecode-proxy.exe [--port 8787] [--host 127.0.0.1] [--model freecode/free]
//
// 环境变量:
//
//	FREECODE_PROXY_PORT     监听端口（默认 8787）
//	FREECODE_PROXY_HOST     监听地址（默认 127.0.0.1）
//	FREECODE_PROXY_MODEL    强制覆盖请求里的 model
//	FREECODE_PROXY_MEDIA    设为 0 关闭 base64 图片上传改写（默认开启）
//	FREECODE_PROXY_CONFIG   覆盖 freecode 配置文件路径（默认自动定位）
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
	modelFlag := fs.String("model", "", "强制覆盖请求里的 model（默认按 freecode 配置里的模型列表透传，未知模型映射为默认模型）")
	showVersion := fs.Bool("version", false, "显示版本号")
	fs.Usage = func() {
		fmt.Print(`freecode-proxy — Anthropic Messages API -> freecode 本机中继

用法: freecode-proxy [选项]

选项:
  --port <n>     监听端口（默认 8787，或 FREECODE_PROXY_PORT）
  --host <addr>  监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）
  --model <id>   强制覆盖请求里的 model（默认按 freecode 配置里的模型列表透传，未知模型映射为默认模型）
  --version      显示版本号
  -h, --help     显示帮助

端点:
  POST /v1/messages              转发到 freecode 中继（流式 SSE 原样透传）
  POST /v1/messages/count_tokens 本地估算 input_tokens
  GET  /v1/models                列出内置模型
  GET  /health                   查看中继配置与连通性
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

	// 启动信息：监听地址、配置路径、中继地址与掩码后的 relayKey。
	fmt.Printf("freecode-proxy 已启动: http://%s\n", addr)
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

// atoiOr 把字符串解析为整数，失败时返回 def。
func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
