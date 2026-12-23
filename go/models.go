package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const modelCatalogTTL = 15 * time.Minute

type modelDef struct {
	ID            string
	Name          string
	Desc          string
	Vision        bool
	Reasoning     bool
	ContextLength int64
}

type cachedModelCatalog struct {
	Defs      []modelDef
	FetchedAt time.Time
}

var staticModelDefs = []modelDef{
	{"flash", "Flash", "Fast all-purpose model with vision support", true, true, 1000000},
	{"pro", "Pro", "Balanced high-capability model for complex tasks", false, true, 1000000},
	{"qwen4-max", "Qwen4-Max", "Flagship model for large tasks with vision support", true, true, 1000000},
	{"qwen3.8-max-preview", "Qwen3.8-Max", "All-round flagship preview model", true, true, 1000000},
	{"qwen3.8-flash", "Qwen3.8-Flash", "Lightweight high-throughput model", true, true, 1000000},
	{"minimax-m4", "MiniMax-M4", "Flagship multimodal model for office, agent and coding tasks", true, true, 1000000},
	{"step-5", "Step-5", "Multimodal model for CLI, research and coding", true, true, 1000000},
	{"glm-5.4", "GLM-5.4", "Coding and multi-step reasoning model", false, true, 1000000},
	{"ling-3.1-flash", "Ling-3.1-Flash", "Long-horizon reasoning model for office and coding", false, true, 1000000},
	{"deepseek-flash", "DeepSeek-V4.1-Flash", "Visual reasoning model for coding and agents", true, true, 1000000},
	{"deepseek-v4-pro", "DeepSeek-V4-Pro", "Deep reasoning model for math and coding", false, true, 1000000},
	{"glm-5.3", "GLM-5.3", "Million-context model for engineering and agents", false, true, 1000000},
	{"glm-5.3-flash", "GLM-5.3-Flash", "Lightweight multimodal vision coding model", true, true, 1000000},
	{"kimi-k3.1-pro", "Kimi-K3.1-Pro", "Long-context model for frontend and deep research", true, true, 1000000},
	{"minimax-m3.1-flash", "MiniMax-M3.1-Flash", "Lightweight multimodal model for office, agent and coding tasks", true, true, 1000000},
}

var intlStaticModelDefs = []modelDef{
	{"qwork-auto", "Standard｜Qwen3.8-Flash", "Standard routing tier for everyday tasks with vision support", true, true, 200000},
	{"qwork-advanced", "Pro", "Pro routing tier for complex tasks with vision support", true, true, 400000},
	{"qwork-ultimate", "Flagship", "Flagship routing tier for large tasks with vision support", true, true, 1000000},
}

func buildModelInfos(defs []modelDef, prefix, owner string) []pluginapi.ModelInfo {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	owner = firstNonEmpty(owner, providerID)
	out := make([]pluginapi.ModelInfo, 0, len(defs))
	for _, m := range defs {
		id := m.ID
		if prefix != "" {
			id = prefix + "/" + m.ID
		}
		mods := []string{"text"}
		if m.Vision {
			mods = append(mods, "image")
		}
		ctxLen := m.ContextLength
		if ctxLen <= 0 {
			ctxLen = 131072
		}
		out = append(out, pluginapi.ModelInfo{
			ID:                         id,
			Object:                     "model",
			OwnedBy:                    owner,
			Type:                       "chat",
			DisplayName:                firstNonEmpty(m.Name, m.ID),
			Name:                       m.ID,
			Description:                m.Desc,
			InputTokenLimit:            ctxLen,
			OutputTokenLimit:           32768,
			ContextLength:              ctxLen,
			MaxCompletionTokens:        32768,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "max_tokens", "stream", "tools", "tool_choice"},
			SupportedInputModalities:   mods,
			SupportedOutputModalities:  []string{"text"},
		})
	}
	return out
}

type rawListingModel struct {
	Key            string `json:"key"`
	DisplayName    string `json:"display_name"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	IsVL           bool   `json:"is_vl"`
	IsReasoning    bool   `json:"is_reasoning"`
	MaxInputTokens int64  `json:"max_input_tokens"`
	ContextWindow  int64  `json:"context_window"`
}

func parseDynamicModelListing(body []byte) []modelDef {
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil || len(raw) == 0 {
		return nil
	}
	// Support both top-level {"qwork":[...]} and enveloped {"data":{"qwork":[...]}}.
	sceneRaw := raw[qwenworkCosyScene]
	if len(sceneRaw) == 0 && len(raw["data"]) > 0 {
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw["data"], &nested) == nil {
			sceneRaw = nested[qwenworkCosyScene]
		}
	}
	if len(sceneRaw) == 0 {
		return nil
	}
	var entries []rawListingModel
	if json.Unmarshal(sceneRaw, &entries) != nil {
		return nil
	}

	seen := map[string]bool{}
	defs := make([]modelDef, 0, len(entries))
	for _, e := range entries {
		key := strings.TrimSpace(e.Key)
		if key == "" || key == "auto" || key == "default" || seen[key] {
			continue
		}
		seen[key] = true
		ctxLen := e.MaxInputTokens
		if ctxLen <= 0 {
			ctxLen = e.ContextWindow
		}
		if ctxLen <= 0 {
			ctxLen = 131072
		}
		defs = append(defs, modelDef{
			ID:            key,
			Name:          firstNonEmpty(e.DisplayName, e.Name, key),
			Desc:          strings.TrimSpace(e.Description),
			Vision:        e.IsVL,
			Reasoning:     e.IsReasoning,
			ContextLength: ctxLen,
		})
	}
	return defs
}

func (s *Service) discoverModels(callbackID string, cred ResolvedCredential, fallback []modelDef) []modelDef {
	if s.RPC == nil || strings.TrimSpace(callbackID) == "" {
		return fallback
	}
	cacheKey := cred.cacheKey()
	now := s.now()

	s.mu.Lock()
	if cached, ok := s.modelCaches[cacheKey]; ok && now.Sub(cached.FetchedAt) < modelCatalogTTL && len(cached.Defs) > 0 {
		out := append([]modelDef(nil), cached.Defs...)
		s.mu.Unlock()
		return out
	}
	s.mu.Unlock()

	target := cred.Origin + qwenworkModelsPath
	headers, err := buildCosyHeaders(target, cred, "", now.Unix())
	if err != nil {
		return fallback
	}
	resp, err := s.doHTTP(callbackID, http.MethodGet, target, headers, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		return fallback
	}
	defs := parseDynamicModelListing(resp.Body)
	if len(defs) == 0 {
		return fallback
	}

	s.mu.Lock()
	s.modelCaches[cacheKey] = cachedModelCatalog{
		Defs:      append([]modelDef(nil), defs...),
		FetchedAt: now,
	}
	s.mu.Unlock()
	return defs
}

func (s *Service) modelsForAuth(req pluginapi.AuthModelRequest, callbackID string) (pluginapi.ModelResponse, error) {
	var doc CredentialFile
	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &doc)
	}
	site, ok := resolveDocSite(doc, req.AuthProvider)
	if !ok {
		site = siteCN
	}
	metadataDisabled, _ := req.Metadata["disabled"].(bool)
	if doc.Disabled || metadataDisabled {
		return pluginapi.ModelResponse{Provider: site.ProviderID, Models: []pluginapi.ModelInfo{}}, nil
	}

	fallback := site.staticModels()
	defs := fallback
	if cred, err := s.resolveCredential(req.StorageJSON, site.ProviderID); err == nil {
		defs = s.discoverModels(callbackID, cred, fallback)
	}

	rules := append([]string{}, req.Host.ExcludedModels[site.ProviderID]...)
	rules = append(rules, doc.ExcludedModels...)
	all := buildModelInfos(defs, s.config().ModelPrefix, site.ProviderID)
	filtered := make([]pluginapi.ModelInfo, 0, len(all))
	for _, m := range all {
		if !modelMatchesAnyRule(m, rules) {
			filtered = append(filtered, m)
		}
	}
	return pluginapi.ModelResponse{Provider: site.ProviderID, Models: filtered}, nil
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
