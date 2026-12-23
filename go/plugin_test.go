package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func newTestService(t *testing.T, rpc RPC) *Service {
	t.Helper()
	s := newService()
	s.RPC = rpc
	s.Policy.SkipResolve = true
	s.BaselinePath = t.TempDir() + "/quota-baseline.json"
	return s
}

func TestRegistrationAndStaticResources(t *testing.T) {
	calledHost := false
	s := newTestService(t, func(method string, _ any) (json.RawMessage, error) {
		calledHost = true
		t.Fatalf("unexpected host callback %s during static operations", method)
		return nil, nil
	})

	regRaw, err := s.dispatch(pluginabi.MethodPluginRegister, []byte(`{"config_yaml":""}`))
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	b, _ := json.Marshal(regRaw)
	var reg struct {
		SchemaVersion uint32             `json:"schema_version"`
		Metadata      pluginapi.Metadata `json:"metadata"`
		Capabilities  map[string]any     `json:"capabilities"`
	}
	if err := json.Unmarshal(b, &reg); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	if reg.SchemaVersion != pluginabi.SchemaVersion {
		t.Fatalf("schema_version = %d, want %d", reg.SchemaVersion, pluginabi.SchemaVersion)
	}
	if reg.Metadata.Name != pluginName || reg.Metadata.Version != pluginVersion {
		t.Fatalf("unexpected metadata: %+v", reg.Metadata)
	}
	if !strings.HasPrefix(reg.Metadata.Logo, "data:image/png;base64,") {
		t.Fatalf("expected embedded PNG data URI logo")
	}

	var desc struct {
		PluginID      string `json:"plugin_id"`
		PluginVersion string `json:"plugin_version"`
		I18n          struct {
			Description map[string]string `json:"description"`
		} `json:"i18n"`
	}
	if err := json.Unmarshal(omcDescriptorJSON, &desc); err != nil {
		t.Fatalf("invalid embedded omc.json: %v", err)
	}
	if desc.PluginID != pluginID || desc.PluginVersion != pluginVersion {
		t.Fatalf("omc.json mismatch: %+v", desc)
	}
	for _, locale := range []string{"zh", "en", "zh-Hant", "ms"} {
		if strings.TrimSpace(desc.I18n.Description[locale]) == "" {
			t.Fatalf("missing locale %q in omc.json", locale)
		}
	}

	for _, suffix := range []string{"/logo.png", "/qwenwork.svg", "/omc.json"} {
		req, _ := json.Marshal(pluginapi.ManagementRequest{Method: http.MethodGet, Path: resourcePrefix + suffix})
		resAny, err := s.dispatch(pluginabi.MethodManagementHandle, req)
		if err != nil {
			t.Fatalf("resource %s error: %v", suffix, err)
		}
		res := resAny.(pluginapi.ManagementResponse)
		if res.StatusCode != http.StatusOK || len(res.Body) == 0 {
			t.Fatalf("resource %s unexpected response: status=%d len=%d", suffix, res.StatusCode, len(res.Body))
		}
	}

	postReq, _ := json.Marshal(pluginapi.ManagementRequest{Method: http.MethodPost, Path: resourcePrefix + "/omc.json"})
	resAny, err := s.dispatch(pluginabi.MethodManagementHandle, postReq)
	if err != nil {
		t.Fatalf("POST resource error: %v", err)
	}
	if resAny.(pluginapi.ManagementResponse).StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST on static resource")
	}

	if calledHost {
		t.Fatalf("static metadata/resources must not call host")
	}
}

func TestConfigReconfigurePrefix(t *testing.T) {
	s := newTestService(t, nil)
	if got := s.config().ModelPrefix; got != "" {
		t.Fatalf("default ModelPrefix = %q, want empty", got)
	}
	req, _ := json.Marshal(map[string]any{"config_yaml": []byte("model_prefix: qwenwork\nallowed_hosts:\n  - custom.example.com\n")})
	if _, err := s.dispatch(pluginabi.MethodPluginReconfigure, req); err != nil {
		t.Fatalf("reconfigure failed: %v", err)
	}
	if got := s.config().ModelPrefix; got != "qwenwork" {
		t.Fatalf("reconfigured ModelPrefix = %q, want qwenwork", got)
	}
	// Clearing model_prefix (omitted key in YAML) restores unprefixed mode.
	clearReq, _ := json.Marshal(map[string]any{"config_yaml": []byte("allowed_hosts: []\n")})
	if _, err := s.dispatch(pluginabi.MethodPluginReconfigure, clearReq); err != nil {
		t.Fatalf("clear reconfigure failed: %v", err)
	}
	if got := s.config().ModelPrefix; got != "" {
		t.Fatalf("cleared ModelPrefix = %q, want empty", got)
	}
}

func TestIdentifiersExposeCNAndIntlWithoutHostCalls(t *testing.T) {
	s := newTestService(t, func(method string, _ any) (json.RawMessage, error) {
		t.Fatalf("unexpected host callback %s during identifier lookup", method)
		return nil, nil
	})

	checkIDs := func(method string) {
		t.Helper()
		resAny, err := s.dispatch(method, nil)
		if err != nil {
			t.Fatalf("%s failed: %v", method, err)
		}
		res := resAny.(map[string]any)
		ids, _ := res["identifiers"].([]string)
		creds, _ := res["credential_providers"].([]string)
		if len(ids) != 2 || ids[0] != providerID || ids[1] != providerIntlID {
			t.Fatalf("%s identifiers = %+v, want [%s %s]", method, ids, providerID, providerIntlID)
		}
		if len(creds) != 2 || creds[0] != providerID || creds[1] != providerIntlID {
			t.Fatalf("%s credential_providers = %+v, want [%s %s]", method, creds, providerID, providerIntlID)
		}
		if method == pluginabi.MethodAuthIdentifier {
			entries, _ := res["entries"].([]pluginapi.AuthProviderEntry)
			if len(entries) != 2 ||
				entries[0].Identifier != providerID || entries[0].Name != providerName ||
				entries[1].Identifier != providerIntlID || entries[1].Name != providerIntlName {
				t.Fatalf("unexpected auth entries: %+v", entries)
			}
		}
	}

	checkIDs(pluginabi.MethodAuthIdentifier)
	checkIDs(pluginabi.MethodExecutorIdentifier)
	checkIDs(pluginabi.MethodQuotaIdentifier)

	descAny, err := s.dispatch(pluginabi.MethodQuotaDescribe, nil)
	if err != nil {
		t.Fatalf("quota.describe failed: %v", err)
	}
	desc := descAny.(pluginapi.QuotaDescribeResponse)
	if len(desc.SupportedProviders) != 2 || desc.SupportedProviders[0] != providerID || desc.SupportedProviders[1] != providerIntlID {
		t.Fatalf("quota.describe SupportedProviders = %+v, want [%s %s]", desc.SupportedProviders, providerID, providerIntlID)
	}
}
