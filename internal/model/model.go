// Package model 维护内置模型清单，并负责请求体里的模型名归一化。
package model

import (
	"encoding/json"
	"log"

	"freecode-proxy/internal/config"
)

// Builtin 是读不到 freecode 配置时 /v1/models 的回退列表。
var Builtin = []config.Model{
	{ID: "freecode/free", Label: "DeepSeek 4.1 Flash 12-14"},
	{ID: "freecode/muse-ember", Label: "Muse Ember 1.1"},
	{ID: "freecode/gemini-neon", Label: "Gemini Helium"},
}

// BuiltinKnown 是内置的已知模型名（带或不带 freecode/ 前缀都算），
// 用于判断请求里的 model 是否需要降级为默认模型。
var BuiltinKnown = map[string]bool{
	"free": true, "freecode/free": true,
	"muse-ember": true, "freecode/muse-ember": true,
	"gemini-neon": true, "freecode/gemini-neon": true,
	"gpt-astra": true, "freecode/gpt-astra": true,
	"ergo": true, "freecode/ergo": true,
}

// IsKnown 判断请求里的模型名是否被接受：内置清单或配置清单里出现过即可，
// 配置里的模型同时接受带/不带 freecode/ 前缀两种写法。
func IsKnown(name string, relay *config.Relay) bool {
	if BuiltinKnown[name] {
		return true
	}
	for _, m := range relay.Models {
		if name == m.ID || name == "freecode/"+m.ID {
			return true
		}
	}
	return false
}

// Normalize 就地修正请求体里的 model 与 max_tokens：
//   - 设置了 forceModel 时无条件覆盖；
//   - model 缺失或不在已知清单里时降级为默认模型（未知模型会打一行日志）；
//   - 未传 max_tokens 时补 8192，避免上游因缺少必填字段报错。
func Normalize(body map[string]any, relay *config.Relay, forceModel string) {
	if forceModel != "" {
		body["model"] = forceModel
	} else {
		name, _ := body["model"].(string)
		switch {
		case name == "":
			body["model"] = relay.DefaultModel
		case !IsKnown(name, relay):
			log.Printf("[model] %s -> %s", name, relay.DefaultModel)
			body["model"] = relay.DefaultModel
		}
	}
	if _, ok := body["max_tokens"]; !ok {
		body["max_tokens"] = json.Number("8192")
	}
}
