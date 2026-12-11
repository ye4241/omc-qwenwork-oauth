package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestDeviceOAuthLoginAndRefresh(t *testing.T) {
	fixedNow := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	pollCount := 0
	s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
		if method != pluginabi.MethodHostHTTPDo {
			t.Fatalf("unexpected RPC method: %s", method)
		}
		b, _ := json.Marshal(payload)
		var wrap struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(b, &wrap)
		switch {
		case strings.Contains(wrap.Request.URL, "/api/v1/deviceToken/poll"):
			pollCount++
			if pollCount == 1 {
				return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusNotFound})
			}
			if pollCount == 2 {
				return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusBadRequest, Body: []byte(`{"code":"pending"}`)})
			}
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"token":"tok_abc","refresh_token":"ref_xyz","expires_at":"2026-12-11T12:00:00Z"}`),
			})
		case strings.Contains(wrap.Request.URL, "/api/v1/adapter/user/account-context"):
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"data":{"user":{"id":"98fa45ab-ac1c-55ee-ad89-3038511230a7","name":"Alice","username":"bz-alice","is_biz":true,"organization":{"id":"org-1","team_id":"team-7","name":"Acme"}}}}`),
			})
		case strings.Contains(wrap.Request.URL, "/api/v1/deviceToken/refresh"):
			var reqBody map[string]any
			_ = json.Unmarshal(wrap.Request.Body, &reqBody)
			if reqBody["target"] != "biz" || reqBody["team_id"] != "team-7" {
				t.Fatalf("expected biz refresh target and team_id, got %+v", reqBody)
			}
			if wrap.Request.Headers.Get("X-QwenWork-Channel") != "stable" || wrap.Request.Headers.Get("X-Request-Id") == "" {
				t.Fatalf("missing QwenWork client headers on refresh: %+v", wrap.Request.Headers)
			}
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"token":"tok_new","refresh_token":"ref_new","expires_at":"2026-12-11T14:00:00Z"}`),
			})
		default:
			t.Fatalf("unexpected URL: %s", wrap.Request.URL)
			return nil, nil
		}
	})
	s.Now = func() time.Time { return fixedNow }

	startRes, err := s.startLogin(pluginapi.AuthLoginStartRequest{})
	if err != nil {
		t.Fatalf("startLogin failed: %v", err)
	}
	u, err := url.Parse(startRes.URL)
	if err != nil || u.Path != "/device/selectAccounts" || u.Query().Get("challenge_method") != "S256" {
		t.Fatalf("unexpected login URL: %s", startRes.URL)
	}

	pending, err := s.pollLogin(pluginapi.AuthLoginPollRequest{State: startRes.State}, "cb1")
	if err != nil || pending.Status != pluginapi.AuthLoginStatusPending {
		t.Fatalf("expected pending on 404, got %+v err=%v", pending, err)
	}

	pending400, err := s.pollLogin(pluginapi.AuthLoginPollRequest{State: startRes.State}, "cb1")
	if err != nil || pending400.Status != pluginapi.AuthLoginStatusPending {
		t.Fatalf("expected pending on 400 during consent, got %+v err=%v", pending400, err)
	}

	done, err := s.pollLogin(pluginapi.AuthLoginPollRequest{State: startRes.State}, "cb1")
	if err != nil || done.Status != pluginapi.AuthLoginStatusSuccess || done.Auth.ID == "" {
		t.Fatalf("expected completed login, got %+v err=%v", done, err)
	}
	if done.Auth.FileName != "qwenwork-98fa45ab-ac1c-55ee-ad89-3038511230a7.json" || done.Auth.Label != "Alice · Acme" {
		t.Fatalf("unexpected auth identity: %+v", done.Auth)
	}

	refRes, err := s.refreshAuth(pluginapi.AuthRefreshRequest{
		AuthID:      done.Auth.ID,
		StorageJSON: done.Auth.StorageJSON,
	}, "cb2")
	if err != nil {
		t.Fatalf("refreshAuth failed: %v", err)
	}
	var refreshed CredentialFile
	_ = json.Unmarshal(refRes.Auth.StorageJSON, &refreshed)
	if refreshed.Token != "tok_new" || refreshed.RefreshToken != "ref_new" {
		t.Fatalf("refreshed tokens not updated: %+v", refreshed)
	}
}

func TestParseAuthImportAndSafety(t *testing.T) {
	s := newTestService(t, nil)

	// Standard imported OAuth JSON (without explicit auth_kind)
	raw := []byte(`{"type":"qwenwork","uid":"user_01","token":"tok_1","refresh_token":"ref_1","label":"Imported"}`)
	res, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: raw})
	if err != nil || !res.Handled || res.Auth.ID != "qwenwork-user_01.json" || res.Auth.Attributes["auth_kind"] != "oauth" {
		t.Fatalf("unexpected parse result: %+v err=%v", res, err)
	}

	// Local import JSON
	localRaw := []byte(`{"type":"qwenwork","auth_kind":"local","auth_dir":"C:\\Users\\demo\\AppData\\Roaming\\QwenWorkCN"}`)
	localRes, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: localRaw})
	if err != nil || !localRes.Handled || localRes.Auth.ID != "qwenwork-local.json" || localRes.Auth.Attributes["auth_kind"] != "local" {
		t.Fatalf("unexpected local parse result: %+v err=%v", localRes, err)
	}

	// Reject unsafe path traversal UID
	badUID := []byte(`{"type":"qwenwork","uid":"../evil","token":"tok_1"}`)
	if _, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: badUID}); err == nil {
		t.Fatalf("expected error for unsafe UID")
	}

	// Reject untrusted origin
	badOrigin := []byte(`{"type":"qwenwork","uid":"u1","token":"tok_1","origin":"https://evil.example.com"}`)
	if _, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: badOrigin}); err == nil {
		t.Fatalf("expected error for untrusted origin")
	}
}

func TestHostPolicyBlocksPrivateIPs(t *testing.T) {
	policy := HostPolicy{
		Resolve: func(_ context.Context, host string) ([]net.IPAddr, error) {
			if host == "private.qwenwork.cn" {
				return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("47.96.1.1")}}, nil
		},
	}
	if _, err := policy.ValidateOrigin(context.Background(), "https://gateway.qwenwork.cn"); err != nil {
		t.Fatalf("valid origin rejected: %v", err)
	}
	if _, err := policy.ValidateOrigin(context.Background(), "http://gateway.qwenwork.cn"); err == nil {
		t.Fatalf("http scheme should be rejected")
	}
	if _, err := policy.ValidateOrigin(context.Background(), "https://private.qwenwork.cn"); err == nil {
		t.Fatalf("loopback IP should be rejected")
	}
	if _, err := policy.ValidateMaaSBase(context.Background(), "https://maas.aliyuncs.com/compatible-mode"); err != nil {
		t.Fatalf("trusted MaaS base rejected: %v", err)
	}
}
