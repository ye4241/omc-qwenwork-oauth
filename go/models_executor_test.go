package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestModelsForAuthFiltering(t *testing.T) {
	s := newTestService(t, nil)

	// Disabled account returns empty model list
	disabledRes, err := s.modelsForAuth(pluginapi.AuthModelRequest{
		StorageJSON: []byte(`{"type":"qwenwork","token":"tok","disabled":true}`),
	})
	if err != nil || len(disabledRes.Models) != 0 {
		t.Fatalf("expected 0 models for disabled account, got %d err=%v", len(disabledRes.Models), err)
	}

	// Excluded models wildcard filtering
	res, err := s.modelsForAuth(pluginapi.AuthModelRequest{
		StorageJSON: []byte(`{"type":"qwenwork","token":"tok","excluded_models":["qwenwork/glm-*"]}`),
		Host: pluginapi.HostConfigSummary{
			ExcludedModels: map[string][]string{"qwenwork": {"step-5-preview"}},
		},
	})
	if err != nil {
		t.Fatalf("modelsForAuth failed: %v", err)
	}
	if len(res.Models) != len(modelDefs)-4 {
		t.Fatalf("got %d models, want %d", len(res.Models), len(modelDefs)-4)
	}
	for _, m := range res.Models {
		if strings.Contains(m.ID, "glm-") || strings.Contains(m.ID, "step-5-preview") {
			t.Fatalf("excluded model leaked: %s", m.ID)
		}
	}
}

func TestExecutorRetryAndRateLimit(t *testing.T) {
	sessionMints := 0
	chatCalls := 0
	s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
		if method != pluginabi.MethodHostHTTPDo {
			t.Fatalf("unexpected RPC %s", method)
		}
		b, _ := json.Marshal(payload)
		var wrap struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(b, &wrap)
		if strings.HasSuffix(wrap.Request.URL, "/api/desktop-sessions") {
			sessionMints++
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"access_token":"sk-mm-ticket","base_url":"https://maas.qwenwork.cn","ttl_ms":7200000}`),
			})
		}
		if strings.HasSuffix(wrap.Request.URL, "/v1/chat/completions") {
			chatCalls++
			if chatCalls == 1 {
				return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusUnauthorized})
			}
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": {"application/json"}},
				Body:       []byte(`{"id":"chatcmpl-1","model":"upstream-flash-v2","choices":[]}`),
			})
		}
		t.Fatalf("unexpected URL: %s", wrap.Request.URL)
		return nil, nil
	})

	req := executorRPCRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:       "qwenwork/flash",
			Format:      "openai",
			Payload:     []byte(`{"model":"qwenwork/flash","messages":[{"role":"user","content":"hi"}]}`),
			StorageJSON: []byte(`{"type":"qwenwork","token":"tok_valid"}`),
		},
		Callback: "cb-exec",
	}
	resp, err := s.execute(req)
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if sessionMints != 2 || chatCalls != 2 {
		t.Fatalf("expected 1 retry after 401 (mints=%d calls=%d)", sessionMints, chatCalls)
	}
	var out map[string]any
	_ = json.Unmarshal(resp.Payload, &out)
	if out["model"] != "flash" {
		t.Fatalf("normalized model = %v, want flash", out["model"])
	}

	// Verify 429 maps to transient_rate_limit with Retry-After
	err429 := s.classifyUpstreamError(http.StatusTooManyRequests, http.Header{"Retry-After": {"15"}})
	if err429.Code != pluginabi.ErrorCodeTransientRateLimit || err429.RetryAfterSeconds != 15 || !err429.Retryable {
		t.Fatalf("unexpected 429 classification: %+v", err429)
	}
}

func TestExecutorStreamSSE(t *testing.T) {
	var mu sync.Mutex
	var emitted []string
	closed := make(chan struct{}, 1)
	readIdx := 0
	chunks := []streamChunk{
		{Payload: []byte("data: {\"id\":\"1\",\"model\":\"raw-model\",\"choices\":[]}\n\n")},
		{Payload: []byte("data: [DONE]\n\n"), Done: true},
	}

	s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
		switch method {
		case pluginabi.MethodHostHTTPDo:
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"access_token":"sk-mm-stream","base_url":"https://maas.qwenwork.cn","ttl_ms":7200000}`),
			})
		case pluginabi.MethodHostHTTPDoStream:
			return json.Marshal(upstreamStream{
				Status:  http.StatusOK,
				Headers: http.Header{"Content-Type": {"text/event-stream"}},
				ID:      "up-stream-1",
			})
		case pluginabi.MethodHostHTTPStreamRead:
			mu.Lock()
			defer mu.Unlock()
			c := chunks[readIdx]
			if readIdx < len(chunks)-1 {
				readIdx++
			}
			return json.Marshal(c)
		case pluginabi.MethodHostHTTPStreamClose:
			return json.Marshal(map[string]any{})
		case pluginabi.MethodHostStreamEmit:
			b, _ := json.Marshal(payload)
			var msg struct {
				Payload []byte `json:"payload"`
			}
			_ = json.Unmarshal(b, &msg)
			mu.Lock()
			emitted = append(emitted, string(msg.Payload))
			mu.Unlock()
			return json.Marshal(map[string]any{})
		case pluginabi.MethodHostStreamClose:
			select {
			case closed <- struct{}{}:
			default:
			}
			return json.Marshal(map[string]any{})
		default:
			t.Fatalf("unexpected method: %s", method)
			return nil, nil
		}
	})

	req := executorRPCRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:       "qwenwork/pro",
			Format:      "openai",
			Payload:     []byte(`{"model":"qwenwork/pro","messages":[{"role":"user","content":"hi"}]}`),
			StorageJSON: []byte(`{"type":"qwenwork","token":"tok_stream"}`),
		},
		Callback: "cb-stream",
		StreamID: "down-stream-1",
	}
	if _, err := s.executeStream(req); err != nil {
		t.Fatalf("executeStream failed: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatalf("stream did not close in time")
	}

	mu.Lock()
	joined := strings.Join(emitted, "")
	mu.Unlock()
	if !strings.Contains(joined, `"model":"pro"`) || !strings.Contains(joined, "data: [DONE]") {
		t.Fatalf("unexpected SSE output: %q", joined)
	}
}

func TestKimiToolCallEmptyContentPadding(t *testing.T) {
	s := newTestService(t, nil)
	req := executorRPCRequest{
		ExecutorRequest: pluginapi.ExecutorRequest{
			Model:       "qwenwork/kimi-k3.1-pro",
			Format:      "openai",
			Payload:     []byte(`{"model":"qwenwork/kimi-k3.1-pro","messages":[{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"ping","arguments":"{}"}}]}]}`),
			StorageJSON: []byte(`{"type":"qwenwork","token":"tok_kimi"}`),
		},
	}
	_, _, encoded, err := s.prepareExecution(req, false)
	if err != nil {
		t.Fatalf("prepareExecution failed: %v", err)
	}
	var out struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(encoded, &out); err != nil || len(out.Messages) != 1 || out.Messages[0].Content != " " {
		t.Fatalf("expected single-space content padding for kimi tool_calls, got %s", string(encoded))
	}
}
