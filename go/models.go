package main

import (
	"encoding/json"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type modelDef struct {
	ID        string
	Name      string
	Desc      string
	Vision    bool
	Reasoning bool
}

var modelDefs = []modelDef{
	{"flash", "Flash", "Fast all-purpose model with vision support", true, true},
	{"pro", "Pro", "Balanced high-capability model for complex tasks", false, true},
	{"qwen4-max", "Qwen4-Max", "Flagship model for large tasks with vision support", true, true},
	{"qwen3.8-max-preview", "Qwen3.8-Max", "All-round flagship preview model", true, true},
	{"qwen3.8-flash", "Qwen3.8-Flash", "Lightweight high-throughput model", true, true},
	{"minimax-m3.1-flash", "MiniMax-M3.1-Flash", "Multimodal model for office, agent and coding tasks", true, true},
	{"glm-5.4", "GLM-5.4", "Coding and multi-step reasoning model", false, true},
	{"ling-3.1-flash", "Ling-3.1-Flash", "Long-horizon reasoning model for office and coding", false, true},
	{"deepseek-flash", "DeepSeek-V4.1-Flash", "Visual reasoning model for coding and agents", true, true},
	{"deepseek-v4-pro", "DeepSeek-V4-Pro", "Deep reasoning model for math and coding", false, true},
	{"glm-5.3", "GLM-5.3", "Million-context model for engineering and agents", false, true},
	{"glm-5.3-flash", "GLM-5.3-Flash", "Lightweight multimodal vision coding model", true, true},
	{"kimi-k3.1-pro", "Kimi-K3.1-Pro", "Long-context model for frontend and deep research", true, true},
	{"step-5-preview", "Step-5-Preview", "Multimodal model for CLI, research and coding", true, true},
}

func catalogModels(prefix string) []pluginapi.ModelInfo {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	out := make([]pluginapi.ModelInfo, 0, len(modelDefs))
	for _, m := range modelDefs {
		id := m.ID
		if prefix != "" {
			id = prefix + "/" + m.ID
		}
		mods := []string{"text"}
		if m.Vision {
			mods = append(mods, "image")
		}
		out = append(out, pluginapi.ModelInfo{
			ID:                         id,
			Object:                     "model",
			OwnedBy:                    providerID,
			Type:                       "chat",
			DisplayName:                m.Name,
			Name:                       m.ID,
			Description:                m.Desc,
			InputTokenLimit:            1000000,
			OutputTokenLimit:           32768,
			ContextLength:              1000000,
			MaxCompletionTokens:        32768,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "max_tokens", "stream", "tools", "tool_choice"},
			SupportedInputModalities:   mods,
			SupportedOutputModalities:  []string{"text"},
		})
	}
	return out
}

func (s *Service) modelsForAuth(req pluginapi.AuthModelRequest) (pluginapi.ModelResponse, error) {
	var doc CredentialFile
	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &doc)
	}
	metadataDisabled, _ := req.Metadata["disabled"].(bool)
	if doc.Disabled || metadataDisabled {
		return pluginapi.ModelResponse{Provider: providerID, Models: []pluginapi.ModelInfo{}}, nil
	}

	rules := append([]string{}, req.Host.ExcludedModels[providerID]...)
	rules = append(rules, doc.ExcludedModels...)
	all := catalogModels(s.config().ModelPrefix)
	filtered := make([]pluginapi.ModelInfo, 0, len(all))
	for _, m := range all {
		if !modelMatchesAnyRule(m, rules) {
			filtered = append(filtered, m)
		}
	}
	return pluginapi.ModelResponse{Provider: providerID, Models: filtered}, nil
}

func modelMatchesAnyRule(model pluginapi.ModelInfo, rules []string) bool {
	for _, rule := range rules {
		if matchesModelPattern(model.ID, rule) || matchesModelPattern(model.Name, rule) {
			return true
		}
	}
	return false
}

func matchesModelPattern(value, pattern string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" || pattern == "null" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return value == pattern
	}
	parts := strings.Split(pattern, "*")
	if prefix := parts[0]; prefix != "" {
		if !strings.HasPrefix(value, prefix) {
			return false
		}
		value = value[len(prefix):]
	}
	if suffix := parts[len(parts)-1]; suffix != "" {
		if !strings.HasSuffix(value, suffix) {
			return false
		}
		value = value[:len(value)-len(suffix)]
	}
	for _, part := range parts[1 : len(parts)-1] {
		if part == "" {
			continue
		}
		idx := strings.Index(value, part)
		if idx < 0 {
			return false
		}
		value = value[idx+len(part):]
	}
	return true
}

func cleanModelName(id, prefix string) string {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	if prefix != "" && strings.HasPrefix(id, prefix+"/") {
		return strings.TrimPrefix(id, prefix+"/")
	}
	return id
}

func isKnownModel(id, prefix string) bool {
	clean := cleanModelName(id, prefix)
	for _, m := range modelDefs {
		if m.ID == clean {
			return true
		}
	}
	return false
}
