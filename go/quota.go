package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const quotaGroupName = "Credits"

var (
	cstZone    = time.FixedZone("CST", 8*3600)
	baselineMu sync.Mutex
)

type accountContextData struct {
	User struct {
		IsBiz      *bool `json:"is_biz"`
		IsBizCamel *bool `json:"isBiz"`
	} `json:"user"`
	Plan struct {
		Name            string  `json:"name"`
		UserType        string  `json:"user_type"`
		IsPersonal      bool    `json:"is_personal_version"`
		NextRefreshDate *string `json:"next_refresh_date"`
		NextDueDate     *string `json:"next_due_date"`
	} `json:"plan"`
	Quota struct {
		Remaining            *float64 `json:"remaining"`
		Total                *float64 `json:"total"`
		Used                 *float64 `json:"used"`
		Exceeded             bool     `json:"exceeded"`
		IsQuotaExceeded      bool     `json:"is_quota_exceeded"`
		IsQuotaExceededCamel bool     `json:"isQuotaExceeded"`
	} `json:"quota"`
}

type accountContextResponse struct {
	Data accountContextData `json:"data"`
}

func (a *accountContextResponse) UnmarshalJSON(raw []byte) error {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if len(env.Data) > 0 && env.Data[0] == '{' {
		return json.Unmarshal(env.Data, &a.Data)
	}
	return json.Unmarshal(raw, &a.Data)
}

func (a accountContextResponse) isBiz() bool {
	if a.Data.User.IsBiz != nil {
		return *a.Data.User.IsBiz
	}
	if a.Data.User.IsBizCamel != nil {
		return *a.Data.User.IsBizCamel
	}
	return false
}

func (a accountContextResponse) isExceeded() bool {
	q := a.Data.Quota
	return q.Exceeded || q.IsQuotaExceeded || q.IsQuotaExceededCamel
}

type walletBalance struct {
	TotalBalance      *float64 `json:"total_balance"`
	TotalBalanceCamel *float64 `json:"totalBalance"`
}

func (b walletBalance) balancePtr() *float64 {
	if b.TotalBalance != nil {
		return b.TotalBalance
	}
	return b.TotalBalanceCamel
}

type activeWallet struct {
	Balance      *float64 `json:"balance"`
	ValidTo      string   `json:"valid_to"`
	ValidToCamel string   `json:"validTo"`
}

func (w activeWallet) validTo() string {
	if strings.TrimSpace(w.ValidTo) != "" {
		return w.ValidTo
	}
	return w.ValidToCamel
}

type activeWalletsGroup struct {
	Wallets []activeWallet `json:"wallets"`
}

type walletsData struct {
	ActiveWallets      activeWalletsGroup `json:"active_wallets"`
	ActiveWalletsCamel activeWalletsGroup `json:"activeWallets"`
	DailyCredits       walletBalance      `json:"daily_credits"`
	LongtermCredits    walletBalance      `json:"longterm_credits"`
	MonthlyCredits     walletBalance      `json:"monthly_credits"`
}

func (d walletsData) wallets() []activeWallet {
	if len(d.ActiveWallets.Wallets) > 0 {
		return d.ActiveWallets.Wallets
	}
	return d.ActiveWalletsCamel.Wallets
}

type walletsResponse struct {
	Data walletsData `json:"data"`
}

func (w *walletsResponse) UnmarshalJSON(raw []byte) error {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if len(env.Data) > 0 && env.Data[0] == '{' {
		return json.Unmarshal(env.Data, &w.Data)
	}
	return json.Unmarshal(raw, &w.Data)
}

type baselineFile struct {
	Peaks map[string]float64 `json:"peaks"`
}

func (s *Service) fetchQuotaJSON(callbackID string, cred ResolvedCredential, target string, out any) error {
	h := clientHeaders()
	h.Set("Authorization", "Bearer "+cred.Token)
	h.Set("Accept", "application/json")
	resp, err := s.doHTTP(callbackID, http.MethodGet, target, h, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fault("invalid_auth", "qwenwork: sign-in expired; sign in again", http.StatusUnauthorized)
	}
	if resp.StatusCode != http.StatusOK {
		return fault("usage_error", fmt.Sprintf("qwenwork: quota endpoint returned HTTP %d", resp.StatusCode), http.StatusBadGateway)
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return fault("usage_error", "qwenwork: malformed quota response", http.StatusBadGateway)
	}
	return nil
}

// fetchQuota queries QwenWork account context and wallets without renewing credentials.
func (s *Service) fetchQuota(req pluginapi.QuotaFetchRequest, callbackID string) (pluginapi.QuotaFetchResponse, error) {
	cred, err := s.resolveCredential(req.StorageJSON, req.Provider)
	if err != nil {
		return pluginapi.QuotaFetchResponse{}, err
	}

	var acct accountContextResponse
	if err := s.fetchQuotaJSON(callbackID, cred, cred.Origin+"/api/v1/adapter/user/account-context?include=user,plan,quota", &acct); err != nil {
		return pluginapi.QuotaFetchResponse{}, err
	}

	var wallets walletsResponse
	walletsOK := false
	if !acct.isBiz() {
		walletsOK = s.fetchQuotaJSON(callbackID, cred, cred.Origin+"/api/v1/adapter/user/wallets", &wallets) == nil
	}

	now := s.now()
	planName := strings.TrimSpace(acct.Data.Plan.Name)
	if planName == "" {
		if site, ok := siteForProvider(cred.Provider); ok {
			planName = site.ProviderName
		} else {
			planName = providerName
		}
	}

	out := pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{
			Plan:     planName,
			TierName: planName,
		},
	}

	// Enterprise/team plans report a shared pool in account-context quota.remaining/total while
	// personal wallet balances are zero; prefer the account quota pool when wallets carry no balance.
	if hasEnterprisePool(acct, wallets, walletsOK) {
		out.Groups = buildEnterpriseQuotaGroups(acct, wallets, now)
	} else if walletsOK {
		out.Groups = s.buildWalletQuotaGroups(req.AuthID, acct, wallets, now)
	}

	// Only populate Summary when no progress buckets could be constructed, avoiding duplicate English rows.
	if len(out.Groups) == 0 {
		out.Summary = fallbackQuotaSummary(acct)
	}
	return out, nil
}

func hasPositiveBalance(b walletBalance) bool {
	bal := b.balancePtr()
	return bal != nil && !math.IsNaN(*bal) && !math.IsInf(*bal, 0) && *bal > 0
}

func hasEnterprisePool(acct accountContextResponse, wallets walletsResponse, walletsOK bool) bool {
	q := acct.Data.Quota
	if q.Total == nil || math.IsNaN(*q.Total) || math.IsInf(*q.Total, 0) || *q.Total <= 0 {
		return false
	}
	if q.Remaining == nil || math.IsNaN(*q.Remaining) || math.IsInf(*q.Remaining, 0) {
		return false
	}
	if !walletsOK {
		return true
	}
	if hasPositiveBalance(wallets.Data.DailyCredits) || hasPositiveBalance(wallets.Data.MonthlyCredits) || hasPositiveBalance(wallets.Data.LongtermCredits) {
		return false
	}
	return true
}

func buildEnterpriseQuotaGroups(acct accountContextResponse, wallets walletsResponse, now time.Time) []pluginapi.QuotaGroup {
	remaining := math.Max(0, *acct.Data.Quota.Remaining)
	total := *acct.Data.Quota.Total
	frac := safeFraction(remaining, total)
	if acct.isExceeded() {
		frac = 0
	}
	usedVal := acct.Data.Quota.Used
	if usedVal == nil && total >= remaining {
		computed := total - remaining
		usedVal = &computed
	}
	isTeam := acct.isBiz() || !acct.Data.Plan.IsPersonal || strings.EqualFold(acct.Data.Plan.UserType, "enterprise")
	var parts []string
	if isTeam {
		parts = append(parts, fmt.Sprintf("Team %s left", formatCredits(remaining)))
		parts = append(parts, fmt.Sprintf("Total %s", formatCredits(total)))
		if usedVal != nil && !math.IsNaN(*usedVal) && !math.IsInf(*usedVal, 0) && *usedVal >= 0 {
			parts = append(parts, fmt.Sprintf("Self %s used", formatCredits(*usedVal)))
		}
	} else {
		parts = append(parts, fmt.Sprintf("%s left", formatCredits(remaining)))
		parts = append(parts, fmt.Sprintf("Total %s", formatCredits(total)))
		if usedVal != nil && !math.IsNaN(*usedVal) && !math.IsInf(*usedVal, 0) && *usedVal >= 0 {
			parts = append(parts, fmt.Sprintf("%s used", formatCredits(*usedVal)))
		}
	}
	desc := strings.Join(parts, " · ")
	// OMC only translates fixed-period windows with periodHours > 0 ("30d" -> 720h -> Monthly/每月)
	// and falls back to "Group 1" when DisplayName is empty.
	bucket := pluginapi.QuotaBucket{
		Window:            "30d",
		RemainingFraction: frac,
		ResetTime:         resolveMonthlyResetTime(acct, wallets, now),
		Description:       desc,
	}
	return []pluginapi.QuotaGroup{{DisplayName: quotaGroupName, Buckets: []pluginapi.QuotaBucket{bucket}}}
}

func fallbackQuotaSummary(acct accountContextResponse) []pluginapi.QuotaMetric {
	summary := make([]pluginapi.QuotaMetric, 0, 2)
	appendMetric := func(key, label string, value *float64) {
		if value == nil || math.IsNaN(*value) || math.IsInf(*value, 0) {
			return
		}
		summary = append(summary, pluginapi.QuotaMetric{
			Key:    key,
			Label:  label,
			Value:  round2(*value),
			Format: "number",
		})
	}
	appendMetric("remaining", "Remaining", acct.Data.Quota.Remaining)
	appendMetric("total", "Total", acct.Data.Quota.Total)
	return summary
}

func (s *Service) buildWalletQuotaGroups(authID string, acct accountContextResponse, wallets walletsResponse, now time.Time) []pluginapi.QuotaGroup {
	monthlyBal := wallets.Data.MonthlyCredits.balancePtr()
	otherBal := wallets.Data.LongtermCredits.balancePtr()
	dailyBal := wallets.Data.DailyCredits.balancePtr()

	if monthlyBal == nil && otherBal == nil && (dailyBal == nil || *dailyBal <= 0) {
		return nil
	}

	peaks := s.recordBaselinePeaks(authID, dailyBal, monthlyBal, otherBal)
	nowCST := now.In(cstZone)
	var buckets []pluginapi.QuotaBucket

	if dailyBal != nil && *dailyBal > 0 {
		frac := safeFraction(*dailyBal, peaks.daily)
		nextDay := time.Date(nowCST.Year(), nowCST.Month(), nowCST.Day()+1, 0, 0, 0, 0, cstZone)
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            "daily",
			RemainingFraction: frac,
			ResetTime:         nextDay.UTC().Format(time.RFC3339),
			Description:       fmt.Sprintf("%s / %s credits left", formatCredits(*dailyBal), formatCredits(peaks.daily)),
		})
	}

	if monthlyBal != nil {
		frac := safeFraction(*monthlyBal, peaks.monthly)
		desc := fmt.Sprintf("%s credits left", formatCredits(*monthlyBal))
		if peaks.monthly > 0 {
			desc = fmt.Sprintf("%s / %s credits left", formatCredits(*monthlyBal), formatCredits(peaks.monthly))
		}
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            "30d",
			RemainingFraction: frac,
			ResetTime:         resolveMonthlyResetTime(acct, wallets, now),
			Description:       desc,
		})
	}

	if otherBal != nil && *otherBal > 0 {
		frac := safeFraction(*otherBal, peaks.other)
		bucket := pluginapi.QuotaBucket{
			Window:            "Extra",
			RemainingFraction: frac,
			Description:       fmt.Sprintf("%s / %s credits left", formatCredits(*otherBal), formatCredits(peaks.other)),
		}
		if reset := resolveMatchingWalletReset(*otherBal, wallets, now); reset != "" {
			bucket.ResetTime = reset
		}
		buckets = append(buckets, bucket)
	}

	if len(buckets) == 0 {
		return nil
	}
	return []pluginapi.QuotaGroup{{DisplayName: quotaGroupName, Buckets: buckets}}
}

type walletPeaks struct {
	daily   float64
	monthly float64
	other   float64
}

func (s *Service) baselineFilePath() string {
	if p := strings.TrimSpace(s.BaselinePath); p != "" {
		return p
	}
	dir, err := os.UserCacheDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, pluginID, "quota-baseline.json")
}

// recordBaselinePeaks updates observed per-account peak balances under a lock using atomic rename.
func (s *Service) recordBaselinePeaks(authID string, daily, monthly, other *float64) walletPeaks {
	baselineMu.Lock()
	defer baselineMu.Unlock()

	path := s.baselineFilePath()
	baseline := baselineFile{Peaks: map[string]float64{}}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &baseline)
	}
	if baseline.Peaks == nil {
		baseline.Peaks = map[string]float64{}
	}

	update := func(suffix string, val *float64) float64 {
		if val == nil || math.IsNaN(*val) || math.IsInf(*val, 0) || *val < 0 {
			return 0
		}
		key := authID + ":" + suffix
		peak := baseline.Peaks[key]
		if *val > peak {
			peak = *val
			baseline.Peaks[key] = peak
		}
		return peak
	}

	peaks := walletPeaks{
		daily:   update("daily", daily),
		monthly: update("monthly", monthly),
		other:   update("other", other),
	}

	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o700)
		if raw, err := json.MarshalIndent(baseline, "", "  "); err == nil {
			tmp := path + ".tmp"
			if os.WriteFile(tmp, raw, 0o600) == nil {
				_ = os.Rename(tmp, path)
			}
		}
	}
	return peaks
}

func parseQuotaTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.ParseInLocation("2006-01-02", s, cstZone); err == nil {
		return t, true
	}
	return time.Time{}, false
}

type walletExpiryBatch struct {
	at      time.Time
	balance float64
}

func aggregateLiveWalletBatches(wallets walletsResponse, now time.Time) []walletExpiryBatch {
	var batches []walletExpiryBatch
	for _, w := range wallets.Data.wallets() {
		if w.Balance == nil || math.IsNaN(*w.Balance) || math.IsInf(*w.Balance, 0) || *w.Balance <= 0 {
			continue
		}
		t, ok := parseQuotaTime(w.validTo())
		if !ok || !t.After(now.Add(-time.Minute)) {
			continue
		}
		merged := false
		for i := range batches {
			if batches[i].at.Equal(t) {
				batches[i].balance += *w.Balance
				merged = true
				break
			}
		}
		if !merged {
			batches = append(batches, walletExpiryBatch{at: t, balance: *w.Balance})
		}
	}
	return batches
}

func resolveMatchingWalletReset(balance float64, wallets walletsResponse, now time.Time) string {
	var matched time.Time
	for _, b := range aggregateLiveWalletBatches(wallets, now) {
		if math.Abs(b.balance-balance) < 0.01 && (matched.IsZero() || b.at.Before(matched)) {
			matched = b.at
		}
	}
	if matched.IsZero() {
		return ""
	}
	return matched.UTC().Format(time.RFC3339)
}

func resolveMonthlyResetTime(acct accountContextResponse, wallets walletsResponse, now time.Time) string {
	nowCST := now.In(cstZone)
	monthlyBal := 0.0
	if ptr := wallets.Data.MonthlyCredits.balancePtr(); ptr != nil {
		monthlyBal = *ptr
	}

	var matched time.Time
	var earliest time.Time
	for _, b := range aggregateLiveWalletBatches(wallets, nowCST) {
		if math.Abs(b.balance-monthlyBal) < 0.01 && (matched.IsZero() || b.at.Before(matched)) {
			matched = b.at
		}
		if earliest.IsZero() || b.at.Before(earliest) {
			earliest = b.at
		}
	}
	if !matched.IsZero() {
		return matched.UTC().Format(time.RFC3339)
	}
	for _, ptr := range []*string{acct.Data.Plan.NextRefreshDate, acct.Data.Plan.NextDueDate} {
		if ptr == nil {
			continue
		}
		if t, ok := parseQuotaTime(*ptr); ok && t.After(nowCST.Add(-time.Minute)) {
			return t.UTC().Format(time.RFC3339)
		}
	}
	if !earliest.IsZero() && earliest.Sub(nowCST) <= 45*24*time.Hour {
		return earliest.UTC().Format(time.RFC3339)
	}
	return time.Date(nowCST.Year(), nowCST.Month()+1, 1, 0, 0, 0, 0, cstZone).UTC().Format(time.RFC3339)
}

func safeFraction(value, peak float64) float64 {
	if peak <= 0 || value <= 0 {
		return 0
	}
	f := value / peak
	if f < 0 {
		f = 0
	}
	if f > 1 {
		f = 1
	}
	return math.Round(f*10000) / 10000
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func formatCredits(v float64) string {
	var text string
	if math.Abs(v-math.Round(v)) < 1e-6 {
		text = fmt.Sprintf("%.0f", math.Round(v))
	} else {
		text = fmt.Sprintf("%.2f", v)
	}
	whole, frac, hasFrac := strings.Cut(text, ".")
	var b strings.Builder
	for i := 0; i < len(whole); i++ {
		if i > 0 && (len(whole)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteByte(whole[i])
	}
	if hasFrac {
		b.WriteByte('.')
		b.WriteString(frac)
	}
	return b.String()
}
