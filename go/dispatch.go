package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
	"gopkg.in/yaml.v3"
)

var pluginVersion = "0.2.114"

// PluginConfig holds user-supplied YAML configuration for the plugin.
type PluginConfig struct {
	ModelPrefix  string   `yaml:"model_prefix"`
	AuthDir      string   `yaml:"auth_dir"`
	BaseURL      string   `yaml:"base_url"`
	AllowedHosts []string `yaml:"allowed_hosts"`
}

func defaultPluginConfig() PluginConfig {
	return PluginConfig{
		ModelPrefix: "",
		AuthDir:     defaultClientAuthDir(),
	}
}

func defaultClientAuthDir() string {
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "QwenWorkCN")
		}
	}
	return ""
}

func parsePluginConfig(raw []byte) (PluginConfig, error) {
	cfg := defaultPluginConfig()
	if len(raw) == 0 {
		return cfg, nil
	}
	var parsed struct {
		ModelPrefix  *string  `yaml:"model_prefix"`
		AuthDir      *string  `yaml:"auth_dir"`
		BaseURL      *string  `yaml:"base_url"`
		AllowedHosts []string `yaml:"allowed_hosts"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		return cfg, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: invalid config YAML", http.StatusBadRequest)
	}
	if parsed.ModelPrefix != nil {
		cfg.ModelPrefix = strings.Trim(strings.TrimSpace(*parsed.ModelPrefix), "/")
	}
	if parsed.AuthDir != nil {
		cfg.AuthDir = strings.TrimSpace(*parsed.AuthDir)
	}
	if parsed.BaseURL != nil {
		cfg.BaseURL = strings.TrimRight(strings.TrimSpace(*parsed.BaseURL), "/")
	}
	cfg.AllowedHosts = parsed.AllowedHosts
	return cfg, nil
}

type RPC func(method string, payload any) (json.RawMessage, error)

type Service struct {
	mu           sync.Mutex
	wg           sync.WaitGroup
	ctx          context.Context
	cancel       context.CancelFunc
	cfg          PluginConfig
	RPC          RPC
	Policy       HostPolicy
	Now          func() time.Time
	BaselinePath string

	stopping    bool
	streams     map[string]bool
	logins      map[string]*loginSession
	sessions    map[string]*sessionTicket
	modelCaches map[string]cachedModelCatalog
	refNames    map[string]bool
	refLess     map[string]bool
	refreshMu   sync.Mutex
	spent       map[string]spentRefresh
	hostDir     string
}

func newService() *Service {
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		ctx:         ctx,
		cancel:      cancel,
		cfg:         defaultPluginConfig(),
		RPC:         callHost,
		streams:     map[string]bool{},
		logins:      map[string]*loginSession{},
		sessions:    map[string]*sessionTicket{},
		modelCaches: map[string]cachedModelCatalog{},
		refNames:    map[string]bool{},
		refLess:     map[string]bool{},
		spent:       map[string]spentRefresh{},
	}
}

var service = newService()

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) config() PluginConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func (s *Service) setHostAuthDir(dir string) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return
	}
	s.mu.Lock()
	s.hostDir = dir
	s.mu.Unlock()
}

func (s *Service) Shutdown() {
	s.mu.Lock()
	s.stopping = true
	cancel := s.cancel
	active := make([]string, 0, len(s.streams))
	for id := range s.streams {
		active = append(active, id)
	}
	s.streams = map[string]bool{}
	s.logins = map[string]*loginSession{}
	s.sessions = map[string]*sessionTicket{}
	s.modelCaches = map[string]cachedModelCatalog{}
	s.refNames = map[string]bool{}
	s.refLess = map[string]bool{}
	s.spent = map[string]spentRefresh{}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, id := range active {
		s.closeUpstreamStream(id)
	}
	s.wg.Wait()
	s.mu.Lock()
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.stopping = false
	s.mu.Unlock()
}

func registration() any {
	return map[string]any{
		"schema_version": pluginabi.SchemaVersion,
		"metadata": pluginapi.Metadata{
			Name:             pluginName,
			Version:          pluginVersion,
			Author:           "ye4241",
			GitHubRepository: "https://github.com/ye4241/omc-qwenwork-oauth",
			Logo:             pluginLogo,
			ConfigFields: []pluginapi.ConfigField{
				{Name: "model_prefix", Type: pluginapi.ConfigFieldTypeString, Default: "", Description: "Optional model ID prefix (e.g. qwenwork); leave empty to expose unprefixed model IDs."},
				{Name: "auth_dir", Type: pluginapi.ConfigFieldTypeString, Default: defaultClientAuthDir(), Description: "Optional Windows QwenWork desktop client data directory for local credential import."},
				{Name: "base_url", Type: pluginapi.ConfigFieldTypeString, Default: "", Description: "Optional HTTPS MaaS base URL override (must pass trusted-host validation)."},
				{Name: "allowed_hosts", Type: pluginapi.ConfigFieldTypeArray, Description: "Additional trusted HTTPS hostnames (exact match; private IPs remain blocked)."},
			},
		},
		"capabilities": map[string]any{
			"auth_provider":           true,
			"model_provider":          true,
			"executor":                true,
			"executor_model_scope":    pluginapi.ExecutorModelScopeOAuth,
			"executor_input_formats":  []string{"openai"},
			"executor_output_formats": []string{"openai"},
			"quota_provider":          true,
			"management_api":          true,
		},
	}
}

func dispatch(method string, b []byte) (any, error) { return service.dispatch(method, b) }

func (s *Service) dispatch(method string, b []byte) (any, error) {
	decode := func(v any) error {
		raw := b
		if len(raw) == 0 {
			raw = []byte("{}")
		}
		if json.Unmarshal(raw, v) != nil {
			return fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: invalid RPC JSON", http.StatusBadRequest)
		}
		return nil
	}

	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		var r struct {
			ConfigYAML []byte `json:"config_yaml"`
		}
		if err := decode(&r); err != nil {
			return nil, err
		}
		cfg, err := parsePluginConfig(r.ConfigYAML)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.cfg = cfg
		s.Policy.Allow = append([]string(nil), cfg.AllowedHosts...)
		s.sessions = map[string]*sessionTicket{}
		s.mu.Unlock()
		return registration(), nil

	case pluginabi.MethodPluginQuiesce, pluginabi.MethodPluginShutdown:
		s.Shutdown()
		return map[string]any{}, nil

	case pluginabi.MethodAuthIdentifier:
		ids := supportedProviders()
		return map[string]any{
			"identifier":           providerID,
			"identifiers":          ids,
			"credential_providers": ids,
			"entries": []pluginapi.AuthProviderEntry{
				{Identifier: providerID, Name: providerName, Logo: providerLogo},
				{Identifier: providerIntlID, Name: providerIntlName, Logo: providerLogo},
			},
		}, nil

	case pluginabi.MethodExecutorIdentifier, pluginabi.MethodQuotaIdentifier:
		ids := supportedProviders()
		return map[string]any{
			"identifier":           providerID,
			"identifiers":          ids,
			"credential_providers": ids,
		}, nil

	case pluginabi.MethodAuthLoginStart:
		var r struct {
			pluginapi.AuthLoginStartRequest
			Callback string `json:"host_callback_id"`
		}
		if err := decode(&r); err != nil {
			return nil, err
		}
		s.setHostAuthDir(r.Host.AuthDir)
		return s.startLogin(r.AuthLoginStartRequest)

	case pluginabi.MethodAuthLoginPoll:
		var r struct {
			pluginapi.AuthLoginPollRequest
			Callback string `json:"host_callback_id"`
		}
		if err := decode(&r); err != nil {
			return nil, err
		}
		s.setHostAuthDir(r.Host.AuthDir)
		return s.pollLogin(r.AuthLoginPollRequest, r.Callback)

	case pluginabi.MethodAuthParse:
		var r pluginapi.AuthParseRequest
		if err := decode(&r); err != nil {
			return nil, err
		}
		s.setHostAuthDir(r.Host.AuthDir)
		return s.parseAuth(r)

	case pluginabi.MethodAuthRefresh:
		var r struct {
			pluginapi.AuthRefreshRequest
			Callback string `json:"host_callback_id"`
		}
		if err := decode(&r); err != nil {
			return nil, err
		}
		s.setHostAuthDir(r.Host.AuthDir)
		return s.refreshAuth(r.AuthRefreshRequest, r.Callback)

	case pluginabi.MethodModelStatic:
		return pluginapi.ModelResponse{Provider: providerID, Models: []pluginapi.ModelInfo{}}, nil

	case pluginabi.MethodModelForAuth:
		var r struct {
			pluginapi.AuthModelRequest
			Callback string `json:"host_callback_id"`
		}
		if err := decode(&r); err != nil {
			return nil, err
		}
		s.setHostAuthDir(r.Host.AuthDir)
		return s.modelsForAuth(r.AuthModelRequest, r.Callback)

	case pluginabi.MethodExecutorExecute:
		var r executorRPCRequest
		if err := decode(&r); err != nil {
			return nil, err
		}
		return s.execute(r)

	case pluginabi.MethodExecutorExecuteStream:
		var r executorRPCRequest
		if err := decode(&r); err != nil {
			return nil, err
		}
		return s.executeStream(r)

	case pluginabi.MethodExecutorCountTokens:
		return map[string]any{"tokens": 0}, nil

	case pluginabi.MethodQuotaDescribe:
		return pluginapi.QuotaDescribeResponse{
			SupportedProviders: supportedProviders(),
			DisplayName:        providerName,
			SupportsReset:      false,
		}, nil

	case pluginabi.MethodQuotaFetch:
		var r struct {
			pluginapi.QuotaFetchRequest
			Callback string `json:"host_callback_id"`
		}
		if err := decode(&r); err != nil {
			return nil, err
		}
		s.setHostAuthDir(r.Host.AuthDir)
		return s.fetchQuota(r.QuotaFetchRequest, r.Callback)

	case pluginabi.MethodQuotaReset:
		return pluginapi.QuotaResetResponse{
			Success: false,
			Message: "QwenWork credits reset on QwenWork's own billing schedule",
		}, nil

	case pluginabi.MethodManagementRegister:
		return managementRoutes(), nil

	case pluginabi.MethodManagementHandle:
		var r pluginapi.ManagementRequest
		if err := decode(&r); err != nil {
			return nil, err
		}
		return handleManagementResource(r)

	default:
		return nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: unsupported operation", http.StatusNotImplemented)
	}
}

func handleMethod(method string, b []byte) ([]byte, bool) {
	v, err := dispatch(method, b)
	if err != nil {
		raw, _ := json.Marshal(pluginabi.Envelope{OK: false, Error: asABI(err)})
		return raw, true
	}
	raw, _ := json.Marshal(v)
	out, _ := json.Marshal(pluginabi.Envelope{OK: true, Result: raw})
	return out, false
}

func errorEnvelope(code, message string, status int, retry bool) []byte {
	b, _ := json.Marshal(pluginabi.Envelope{
		OK:    false,
		Error: &pluginabi.Error{Code: code, Message: message, HTTPStatus: status, Retryable: retry},
	})
	return b
}

func fault(code, msg string, status int) *pluginabi.Error {
	return &pluginabi.Error{Code: code, Message: msg, HTTPStatus: status}
}

func asABI(err error) *pluginabi.Error {
	var abiErr *pluginabi.Error
	if errors.As(err, &abiErr) && abiErr != nil {
		return abiErr
	}
	return &pluginabi.Error{
		Code:       "upstream_error",
		Message:    err.Error(),
		HTTPStatus: http.StatusBadGateway,
	}
}
