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
			if wrap.Request.Headers.Get("X-QwenWork-Channel") != "stable" ||
				wrap.Request.Headers.Get("X-Request-Id") == "" ||
				wrap.Request.Headers.Get("User-Agent") != "qoderwork/1.2.1" ||
				wrap.Request.Headers.Get("X-QwenWork-Version") != "1.2.1" ||
				wrap.Request.Headers.Get("X-QwenWork-Release-Version") != "1.2.1-26092107" ||
				wrap.Request.Headers.Get("X-QwenWork-Build") != "26092107" {
				t.Fatalf("missing or mismatched QwenWork client headers on refresh: %+v", wrap.Request.Headers)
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

func TestParseAuthExpiredSchedulesImmediateRefresh(t *testing.T) {
	fixedNow := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	s := newTestService(t, nil)
	s.Now = func() time.Time { return fixedNow }

	// Expired token must schedule immediate refresh (not +50m) and expose CPA auto-refresh metadata.
	expiredRaw := []byte(`{"type":"qwenwork","uid":"u1","token":"tok_old","refresh_token":"ref_1","expires_at":"2026-12-18T07:00:00Z","updated_at":"2026-12-11T07:00:00Z"}`)
	res, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: expiredRaw})
	if err != nil || !res.Handled {
		t.Fatalf("parseAuth failed: %+v err=%v", res, err)
	}
	if !res.Auth.NextRefreshAfter.Equal(fixedNow) {
		t.Fatalf("NextRefreshAfter for expired token = %v, want immediate %v", res.Auth.NextRefreshAfter, fixedNow)
	}
	if res.Auth.Metadata["refresh_interval_seconds"] != refreshLeadSeconds ||
		res.Auth.Attributes["refresh_interval_seconds"] != "600" ||
		res.Auth.Metadata["expires_at"] != "2026-12-18T07:00:00Z" ||
		res.Auth.Metadata["last_refresh"] != "2026-12-11T07:00:00Z" {
		t.Fatalf("missing CPA auto-refresh metadata: attrs=%+v meta=%+v", res.Auth.Attributes, res.Auth.Metadata)
	}

	// Local credential must not advertise refresh_interval_seconds.
	localRaw := []byte(`{"type":"qwenwork","auth_kind":"local","auth_dir":"C:\\QwenWorkCN"}`)
	localRes, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: localRaw})
	if err != nil || !localRes.Handled {
		t.Fatalf("local parseAuth failed: %+v err=%v", localRes, err)
	}
	if _, has := localRes.Auth.Metadata["refresh_interval_seconds"]; has {
		t.Fatalf("local auth must not set refresh_interval_seconds: %+v", localRes.Auth.Metadata)
	}

	// Token within 10-minute lead window must also schedule immediate refresh.
	nearRaw := []byte(`{"type":"qwenwork","uid":"u1","token":"tok_old","refresh_token":"ref_1","expires_at":"2026-12-18T08:05:00Z"}`)
	nearRes, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: nearRaw})
	if err != nil || !nearRes.Auth.NextRefreshAfter.Equal(fixedNow) {
		t.Fatalf("NextRefreshAfter for near-expiry token = %v, want %v (err=%v)", nearRes.Auth.NextRefreshAfter, fixedNow, err)
	}

	// Valid future token schedules 10 minutes before expiry.
	futureRaw := []byte(`{"type":"qwenwork","uid":"u1","token":"tok_ok","refresh_token":"ref_1","expires_at":"2026-12-18T10:00:00Z"}`)
	futureRes, err := s.parseAuth(pluginapi.AuthParseRequest{RawJSON: futureRaw})
	wantFuture := time.Date(2026, 12, 18, 9, 50, 0, 0, time.UTC)
	if err != nil || !futureRes.Auth.NextRefreshAfter.Equal(wantFuture) {
		t.Fatalf("NextRefreshAfter for future token = %v, want %v (err=%v)", futureRes.Auth.NextRefreshAfter, wantFuture, err)
	}
}

func TestRefreshExpiresInAndSpentDeduplication(t *testing.T) {
	fixedNow := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	refreshCalls := 0
	s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
		if method != pluginabi.MethodHostHTTPDo {
			t.Fatalf("unexpected RPC method: %s", method)
		}
		refreshCalls++
		return json.Marshal(pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Body:       []byte(`{"token":"tok_rotated","refresh_token":"ref_rotated","expires_in":3600}`),
		})
	})
	s.Now = func() time.Time { return fixedNow }

	origStorage := []byte(`{"type":"qwenwork","uid":"u1","token":"tok_old","refresh_token":"ref_once","expires_at":"2026-12-18T07:00:00Z"}`)
	first, err := s.refreshAuth(pluginapi.AuthRefreshRequest{AuthID: "qwenwork-u1.json", StorageJSON: origStorage}, "cb1")
	if err != nil {
		t.Fatalf("first refreshAuth failed: %v", err)
	}
	var doc1 CredentialFile
	_ = json.Unmarshal(first.Auth.StorageJSON, &doc1)
	if doc1.Token != "tok_rotated" || doc1.RefreshToken != "ref_rotated" || doc1.ExpiresAt != "2026-12-18T09:00:00Z" {
		t.Fatalf("unexpected refreshed doc: %+v", doc1)
	}
	wantNext := time.Date(2026, 12, 18, 8, 50, 0, 0, time.UTC)
	if !first.NextRefreshAfter.Equal(wantNext) {
		t.Fatalf("NextRefreshAfter = %v, want %v", first.NextRefreshAfter, wantNext)
	}

	// Second refresh with the same stale StorageJSON reuses the spent result without a second HTTP call.
	second, err := s.refreshAuth(pluginapi.AuthRefreshRequest{AuthID: "qwenwork-u1.json", StorageJSON: origStorage}, "cb2")
	if err != nil {
		t.Fatalf("second refreshAuth failed: %v", err)
	}
	if refreshCalls != 1 {
		t.Fatalf("expected 1 upstream refresh call (deduplicated), got %d", refreshCalls)
	}
	var doc2 CredentialFile
	_ = json.Unmarshal(second.Auth.StorageJSON, &doc2)
	if doc2.Token != "tok_rotated" || doc2.RefreshToken != "ref_rotated" {
		t.Fatalf("deduplicated refresh returned wrong tokens: %+v", doc2)
	}

	// resolveCredential with pre-save StorageJSON also sees the in-memory rotated token (read-only).
	cred, err := s.resolveCredential(origStorage)
	if err != nil {
		t.Fatalf("resolveCredential failed: %v", err)
	}
	if cred.Token != "tok_rotated" {
		t.Fatalf("resolveCredential token = %q, want tok_rotated", cred.Token)
	}
}

func TestParseAccountIdentityShapes(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantID   string
		wantTeam string
	}{
		{
			name:     "wrapped user with top-level orgId and user team_id",
			body:     `{"data":{"user":{"id":"u","is_biz":true,"team_id":"t"},"orgId":"o"}}`,
			wantID:   "biz",
			wantTeam: "t",
		},
		{
			name:     "camelCase isBiz and organization.teamId",
			body:     `{"data":{"id":"u","isBiz":true,"organization":{"id":"o","teamId":"t"}}}`,
			wantID:   "biz",
			wantTeam: "t",
		},
		{
			name:     "bare unwrapped object",
			body:     `{"user":{"id":"u","is_biz":true},"organization":{"org_id":"o","team_id":"t"}}`,
			wantID:   "biz",
			wantTeam: "t",
		},
		{
			name:     "biz without team_id is not biz",
			body:     `{"data":{"user":{"id":"u","is_biz":true},"organization":{"org_id":"o"}}}`,
			wantID:   "",
			wantTeam: "",
		},
		{
			name:     "is_biz false with org and team is personal",
			body:     `{"data":{"user":{"id":"u","is_biz":false},"organization":{"org_id":"o","team_id":"t"}}}`,
			wantID:   "",
			wantTeam: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseAccountIdentity([]byte(tc.body))
			if got.Identity != tc.wantID || got.TeamID != tc.wantTeam {
				t.Fatalf("got {Identity:%q TeamID:%q}, want {Identity:%q TeamID:%q}", got.Identity, got.TeamID, tc.wantID, tc.wantTeam)
			}
		})
	}
}

func TestEnterpriseOriginRefreshOmitsRedirectURI(t *testing.T) {
	s := newTestService(t, func(_ string, payload any) (json.RawMessage, error) {
		b, _ := json.Marshal(payload)
		var wrap struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(b, &wrap)
		var body map[string]any
		_ = json.Unmarshal(wrap.Request.Body, &body)
		if _, hasRedirect := body["redirect_uri"]; hasRedirect {
			t.Fatalf("enterprise origin refresh must omit redirect_uri, got %+v", body)
		}
		if body["target"] != "c" {
			t.Fatalf("expected target=c, got %+v", body)
		}
		return json.Marshal(pluginapi.HTTPResponse{
			StatusCode: http.StatusOK,
			Body:       []byte(`{"token":"tok_ent","refresh_token":"ref_ent","expires_in":3600}`),
		})
	})
	storage := []byte(`{"type":"qwenwork","uid":"u1","token":"tok_old","refresh_token":"ref_old","origin":"https://acme.vpc.qwenwork.cn"}`)
	if _, err := s.refreshAuth(pluginapi.AuthRefreshRequest{AuthID: "qwenwork-u1.json", StorageJSON: storage}, "cb-ent"); err != nil {
		t.Fatalf("enterprise refreshAuth failed: %v", err)
	}
}
