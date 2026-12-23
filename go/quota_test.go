package main

import (
	"encoding/json"
	"math"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func TestQuotaFetchEnterprisePersonalAndFallback(t *testing.T) {
	fixedNow := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC) // 10:00 CST
	futureValidTo := "2026-12-26T00:00:00+08:00"
	expectedValidUTC := "2026-12-25T16:00:00Z"

	tests := []struct {
		name           string
		accountBody    string
		walletsBody    string
		walletsStatus  int
		wantBuckets    []string
		wantResetMonth string
		wantFirstFrac  float64
		wantFirstDesc  string
		wantSummaryLen int
	}{
		{
			name:           "enterprise plan with zero personal wallets uses shared account quota pool",
			accountBody:    `{"data":{"plan":{"name":"企业基础版","user_type":"enterprise","is_personal_version":false,"next_due_date":"2027-01-07T16:00:01Z"},"quota":{"total":1000000,"used":946.7,"remaining":832263.196,"exceeded":false}}}`,
			walletsBody:    `{"data":{"active_wallets":{"wallets":[]},"daily_credits":{"total_balance":0},"monthly_credits":{"total_balance":0},"longterm_credits":{"total_balance":0}}}`,
			walletsStatus:  http.StatusOK,
			wantBuckets:    []string{"30d"},
			wantResetMonth: "2027-01-07T16:00:01Z",
			wantFirstFrac:  0.8323,
			wantFirstDesc:  "Team 832,263.20 left · Total 1,000,000 · Self 946.70 used",
			wantSummaryLen: 0,
		},
		{
			name:           "personal plan with daily monthly and extra wallets uses localized short window keys",
			accountBody:    `{"data":{"plan":{"name":"Free Plan","is_personal_version":true},"quota":{"remaining":2125.5,"total":null}}}`,
			walletsBody:    `{"data":{"active_wallets":{"wallets":[{"balance":100,"valid_to":"` + futureValidTo + `"}]},"daily_credits":{"total_balance":50},"monthly_credits":{"total_balance":100},"longterm_credits":{"total_balance":1975.5}}}`,
			walletsStatus:  http.StatusOK,
			wantBuckets:    []string{"daily", "30d", "Extra"},
			wantResetMonth: expectedValidUTC,
			wantFirstFrac:  1,
			wantFirstDesc:  "50 / 50 credits left",
			wantSummaryLen: 0,
		},
		{
			name:           "personal plan wallets failure without total falls back to summary",
			accountBody:    `{"data":{"plan":{"name":"Free"},"quota":{"remaining":30}}}`,
			walletsStatus:  http.StatusBadGateway,
			wantBuckets:    nil,
			wantSummaryLen: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
				if method != pluginabi.MethodHostHTTPDo {
					t.Fatalf("unexpected method %s", method)
				}
				b, _ := json.Marshal(payload)
				var wrap struct {
					Request pluginapi.HTTPRequest `json:"request"`
				}
				_ = json.Unmarshal(b, &wrap)
				if strings.Contains(wrap.Request.URL, "/account-context") {
					return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusOK, Body: []byte(tc.accountBody)})
				}
				if strings.Contains(wrap.Request.URL, "/wallets") {
					return json.Marshal(pluginapi.HTTPResponse{StatusCode: tc.walletsStatus, Body: []byte(tc.walletsBody)})
				}
				t.Fatalf("unexpected URL %s", wrap.Request.URL)
				return nil, nil
			})
			s.Now = func() time.Time { return fixedNow }
			_ = os.WriteFile(s.BaselinePath, []byte(`{"peaks":{"acc1:daily":50,"acc1:monthly":100,"acc1:other":2000}}`), 0o600)

			storage, _ := json.Marshal(CredentialFile{Type: providerID, Token: "tok_q"})
			res, err := s.fetchQuota(pluginapi.QuotaFetchRequest{AuthID: "acc1", StorageJSON: storage}, "cb-q")
			if err != nil {
				t.Fatalf("fetchQuota failed: %v", err)
			}
			if res.Subscription == nil || res.Subscription.Plan == "" {
				t.Fatalf("expected subscription info, got %+v", res.Subscription)
			}
			if len(res.Summary) != tc.wantSummaryLen {
				t.Fatalf("len(Summary) = %d, want %d (%+v)", len(res.Summary), tc.wantSummaryLen, res.Summary)
			}
			if len(tc.wantBuckets) == 0 {
				if len(res.Groups) != 0 {
					t.Fatalf("expected no groups on fallback, got %+v", res.Groups)
				}
				return
			}
			if len(res.Groups) != 1 || res.Groups[0].DisplayName != quotaGroupName || len(res.Groups[0].Buckets) != len(tc.wantBuckets) {
				t.Fatalf("unexpected groups: %+v", res.Groups)
			}
			for i, wantWin := range tc.wantBuckets {
				bucket := res.Groups[0].Buckets[i]
				if bucket.Window != wantWin {
					t.Fatalf("bucket[%d].Window = %q, want %q", i, bucket.Window, wantWin)
				}
				if wantWin == "30d" && bucket.ResetTime != tc.wantResetMonth {
					t.Fatalf("monthly ResetTime = %q, want %q", bucket.ResetTime, tc.wantResetMonth)
				}
			}
			first := res.Groups[0].Buckets[0]
			if math.Abs(first.RemainingFraction-tc.wantFirstFrac) > 1e-6 {
				t.Fatalf("first RemainingFraction = %v, want %v", first.RemainingFraction, tc.wantFirstFrac)
			}
			if first.Description != tc.wantFirstDesc {
				t.Fatalf("first Description = %q, want %q", first.Description, tc.wantFirstDesc)
			}
		})
	}
}

func TestQuotaFetchAuthErrorAndConcurrentBaseline(t *testing.T) {
	s := newTestService(t, func(_ string, payload any) (json.RawMessage, error) {
		b, _ := json.Marshal(payload)
		var wrap struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(b, &wrap)
		if strings.Contains(wrap.Request.URL, "/account-context") {
			return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusUnauthorized})
		}
		return nil, nil
	})
	storage, _ := json.Marshal(CredentialFile{Type: providerID, Token: "expired_tok"})
	if _, err := s.fetchQuota(pluginapi.QuotaFetchRequest{AuthID: "acc-expired", StorageJSON: storage}, "cb"); err == nil {
		t.Fatalf("expected error on 401")
	} else if asABI(err).Code != "invalid_auth" {
		t.Fatalf("expected invalid_auth, got %+v", asABI(err))
	}

	var wg sync.WaitGroup
	for i := 1; i <= 16; i++ {
		val := float64(i * 10)
		wg.Add(1)
		go func(v float64) {
			defer wg.Done()
			s.recordBaselinePeaks("race-acc", nil, &v, nil)
		}(val)
	}
	wg.Wait()
	v := 100.0
	peaks := s.recordBaselinePeaks("race-acc", nil, &v, nil)
	if peaks.monthly != 160 {
		t.Fatalf("expected peak 160, got %v", peaks.monthly)
	}
}

func TestQuotaFetchBizSkipsWalletsAndBareCamelCaseWallets(t *testing.T) {
	fixedNow := time.Date(2026, 12, 11, 2, 0, 0, 0, time.UTC)

	t.Run("biz account skips wallets endpoint and derives used from total-remaining", func(t *testing.T) {
		walletsCalled := false
		s := newTestService(t, func(_ string, payload any) (json.RawMessage, error) {
			b, _ := json.Marshal(payload)
			var wrap struct {
				Request pluginapi.HTTPRequest `json:"request"`
			}
			_ = json.Unmarshal(b, &wrap)
			if strings.Contains(wrap.Request.URL, "/wallets") {
				walletsCalled = true
				return json.Marshal(pluginapi.HTTPResponse{StatusCode: http.StatusNotFound})
			}
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"data":{"user":{"id":"u1","is_biz":true},"plan":{"name":"Team"},"quota":{"total":100,"remaining":60}}}`),
			})
		})
		s.Now = func() time.Time { return fixedNow }
		storage, _ := json.Marshal(CredentialFile{Type: providerID, Token: "tok_biz"})
		res, err := s.fetchQuota(pluginapi.QuotaFetchRequest{AuthID: "biz1", StorageJSON: storage}, "cb-biz")
		if err != nil {
			t.Fatalf("fetchQuota failed: %v", err)
		}
		if walletsCalled {
			t.Fatalf("biz account should not call /wallets")
		}
		if len(res.Groups) != 1 || len(res.Groups[0].Buckets) != 1 {
			t.Fatalf("unexpected groups: %+v", res.Groups)
		}
		if want := "Team 60 left · Total 100 · Self 40 used"; res.Groups[0].Buckets[0].Description != want {
			t.Fatalf("description = %q, want %q", res.Groups[0].Buckets[0].Description, want)
		}
	})

	t.Run("bare unwrapped responses with camelCase fields and merged same-timestamp wallets", func(t *testing.T) {
		s := newTestService(t, func(_ string, payload any) (json.RawMessage, error) {
			b, _ := json.Marshal(payload)
			var wrap struct {
				Request pluginapi.HTTPRequest `json:"request"`
			}
			_ = json.Unmarshal(b, &wrap)
			if strings.Contains(wrap.Request.URL, "/account-context") {
				return json.Marshal(pluginapi.HTTPResponse{
					StatusCode: http.StatusOK,
					Body:       []byte(`{"user":{"id":"u2"},"plan":{"name":"Free","is_personal_version":true},"quota":{"remaining":110,"total":null}}`),
				})
			}
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"activeWallets":{"wallets":[{"balance":60,"validTo":"2026-12-31T23:59:59+08:00"},{"balance":50,"validTo":"2026-12-31T23:59:59+08:00"}]},"monthly_credits":{"totalBalance":110}}`),
			})
		})
		s.Now = func() time.Time { return fixedNow }
		storage, _ := json.Marshal(CredentialFile{Type: providerID, Token: "tok_bare"})
		res, err := s.fetchQuota(pluginapi.QuotaFetchRequest{AuthID: "bare1", StorageJSON: storage}, "cb-bare")
		if err != nil {
			t.Fatalf("fetchQuota failed: %v", err)
		}
		if len(res.Groups) != 1 || len(res.Groups[0].Buckets) != 1 {
			t.Fatalf("unexpected groups: %+v", res.Groups)
		}
		if res.Groups[0].Buckets[0].ResetTime != "2026-12-31T15:59:59Z" {
			t.Fatalf("ResetTime = %q, want 2026-12-31T15:59:59Z", res.Groups[0].Buckets[0].ResetTime)
		}
	})
}

func TestQuotaFetchIntlUsesOnlyIntlGatewayAndIsReadOnly(t *testing.T) {
	fixedNow := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	var seenURLs []string
	s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
		if method != pluginabi.MethodHostHTTPDo {
			t.Fatalf("unexpected method %s", method)
		}
		b, _ := json.Marshal(payload)
		var wrap struct {
			Request pluginapi.HTTPRequest `json:"request"`
		}
		_ = json.Unmarshal(b, &wrap)
		seenURLs = append(seenURLs, wrap.Request.URL)
		if strings.Contains(wrap.Request.URL, "/refresh") {
			t.Fatalf("quota.fetch must remain read-only and never refresh: %s", wrap.Request.URL)
		}
		if !strings.HasPrefix(wrap.Request.URL, "https://gateway.qwenwork.ai/") {
			t.Fatalf("intl quota must hit only gateway.qwenwork.ai, got %s", wrap.Request.URL)
		}
		if strings.Contains(wrap.Request.URL, "/account-context") {
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"data":{"user":{"id":"u1","is_biz":false},"plan":{"name":""},"quota":{"remaining":552.33,"total":null}}}`),
			})
		}
		if strings.Contains(wrap.Request.URL, "/wallets") {
			return json.Marshal(pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Body:       []byte(`{"data":{"monthly_credits":{"total_balance":552.33}}}`),
			})
		}
		t.Fatalf("unexpected URL %s", wrap.Request.URL)
		return nil, nil
	})
	s.Now = func() time.Time { return fixedNow }

	storage, _ := json.Marshal(CredentialFile{Type: providerIntlID, Token: "dt_intl", RefreshToken: "dtr_intl"})
	res, err := s.fetchQuota(pluginapi.QuotaFetchRequest{AuthID: "intl1", Provider: providerIntlID, StorageJSON: storage}, "cb-intl-q")
	if err != nil {
		t.Fatalf("intl fetchQuota failed: %v", err)
	}
	if res.Subscription == nil || res.Subscription.Plan != providerIntlName {
		t.Fatalf("expected fallback plan %q, got %+v", providerIntlName, res.Subscription)
	}
	if len(seenURLs) != 2 {
		t.Fatalf("expected account-context and wallets calls on gateway.qwenwork.ai, got %+v", seenURLs)
	}
}
