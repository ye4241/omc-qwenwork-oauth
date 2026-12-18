package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	deviceFlowTTL = 10 * time.Minute
	keepSpentTTL  = time.Hour
)

type spentRefresh struct {
	token            string
	refreshToken     string
	expiresAt        string
	refreshExpiresAt string
	recordedAt       time.Time
}

type loginSession struct {
	verifier  string
	challenge string
	machineID string
	createdAt time.Time
}

func newPKCE() (verifier, challenge string) {
	var b [48]byte
	_, _ = rand.Read(b[:])
	verifier = base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func (s *Service) sweepLoginsLocked(now time.Time) {
	for k, v := range s.logins {
		if now.Sub(v.createdAt) > deviceFlowTTL {
			delete(s.logins, k)
		}
	}
}

func (s *Service) startLogin(_ pluginapi.AuthLoginStartRequest) (pluginapi.AuthLoginStartResponse, error) {
	now := s.now()
	verifier, challenge := newPKCE()
	nonce := newUUID()
	machineID := newUUID()

	s.mu.Lock()
	s.sweepLoginsLocked(now)
	s.logins[nonce] = &loginSession{
		verifier:  verifier,
		challenge: challenge,
		machineID: machineID,
		createdAt: now,
	}
	s.mu.Unlock()

	q := url.Values{}
	q.Set("challenge", challenge)
	q.Set("challenge_method", "S256")
	q.Set("nonce", nonce)
	q.Set("machine_id", machineID)
	q.Set("client_id", oauthClientID)
	q.Set("redirect_uri", oauthRedirect)

	return pluginapi.AuthLoginStartResponse{
		Provider:  providerID,
		URL:       defaultOrigin + "/device/selectAccounts?" + q.Encode(),
		State:     nonce,
		ExpiresAt: now.Add(deviceFlowTTL),
		Metadata:  map[string]any{"machine_id": machineID},
	}, nil
}

func (s *Service) pollLogin(req pluginapi.AuthLoginPollRequest, callbackID string) (pluginapi.AuthLoginPollResponse, error) {
	now := s.now()
	state := strings.TrimSpace(req.State)
	s.mu.Lock()
	st := s.logins[state]
	if st != nil && now.Sub(st.createdAt) > deviceFlowTTL {
		delete(s.logins, state)
		st = nil
	}
	s.mu.Unlock()
	if st == nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "sign-in session expired or not found; start again",
		}, nil
	}

	q := url.Values{}
	q.Set("nonce", state)
	q.Set("verifier", st.verifier)
	q.Set("challenge_method", "S256")

	h := clientHeaders()
	h.Set("Accept", "application/json")
	h.Set("X-Request-Id", newUUID())

	resp, err := s.doHTTP(callbackID, http.MethodGet, defaultOrigin+"/api/v1/deviceToken/poll?"+q.Encode(), h, nil)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for browser sign-in",
		}, nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for browser sign-in",
		}, nil
	}
	if resp.StatusCode == http.StatusBadRequest {
		lower := strings.ToLower(string(resp.Body))
		if strings.Contains(lower, "access_denied") || strings.Contains(lower, "denied") || strings.Contains(lower, "rejected") {
			return pluginapi.AuthLoginPollResponse{
				Status:  pluginapi.AuthLoginStatusError,
				Message: "authorization was declined in browser",
			}, nil
		}
		if strings.Contains(lower, "expired") {
			s.mu.Lock()
			delete(s.logins, state)
			s.mu.Unlock()
			return pluginapi.AuthLoginPollResponse{
				Status:  pluginapi.AuthLoginStatusError,
				Message: "sign-in session expired; start again",
			}, nil
		}
		// QwenWork may answer HTTP 400 while the user is still on the /consent page; keep polling.
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for browser sign-in",
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: fmt.Sprintf("device token poll failed (HTTP %d)", resp.StatusCode),
		}, nil
	}

	var out struct {
		Token            string `json:"token"`
		DeviceToken      string `json:"device_token"`
		RefreshToken     string `json:"refresh_token"`
		UserID           string `json:"user_id"`
		ExpiresAt        string `json:"expires_at"`
		ExpiresIn        int64  `json:"expires_in"`
		RefreshExpiresAt string `json:"refresh_token_expires_at"`
	}
	if json.Unmarshal(resp.Body, &out) != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "malformed device token response",
		}, nil
	}
	token := firstNonEmpty(out.Token, out.DeviceToken)
	if token == "" {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for browser sign-in",
		}, nil
	}
	if !safeToken(token) || !safeToken(out.RefreshToken) {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "device token response missing valid credentials",
		}, nil
	}

	s.mu.Lock()
	delete(s.logins, state)
	s.mu.Unlock()

	identity := s.fetchAccountIdentity(callbackID, defaultOrigin, token)
	if identity.UID == "" {
		identity.UID = strings.TrimSpace(out.UserID)
	}
	accountSuffix := shortTokenHash(token)
	if validAccountID(identity.UID) {
		accountSuffix = identity.UID
	}
	fileName := providerID + "-" + accountSuffix + ".json"
	label := friendlyAccountLabel(identity, accountSuffix)
	expiresAt := resolveDeviceExpiresAt(out.ExpiresAt, out.ExpiresIn, now)

	doc := CredentialFile{
		Type:             providerID,
		Provider:         providerID,
		OAuthProvider:    providerID,
		AuthKind:         "oauth",
		AccountID:        providerID + "-" + accountSuffix,
		UpdatedAt:        now.UTC().Format(time.RFC3339),
		Token:            token,
		RefreshToken:     out.RefreshToken,
		ExpiresAt:        expiresAt,
		RefreshExpiresAt: out.RefreshExpiresAt,
		MachineID:        st.machineID,
		UID:              identity.UID,
		Identity:         identity.Identity,
		TeamID:           identity.TeamID,
		Label:            label,
		Name:             label,
		DisplayName:      label,
		KeySource:        "oauth",
		Origin:           defaultOrigin,
	}
	storage, err := json.Marshal(doc)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{}, fault("internal_error", "qwenwork: failed to encode credential", http.StatusInternalServerError)
	}
	next := nextRefreshAt(doc.ExpiresAt, now)
	meta := map[string]any{
		"type":      providerID,
		"auth_kind": "oauth",
		"uid":       identity.UID,
		"label":     label,
	}
	if identity.OrgName != "" {
		meta["org"] = identity.OrgName
	}
	auth := pluginapi.AuthData{
		Provider:         providerID,
		ID:               fileName,
		FileName:         fileName,
		Label:            label,
		StorageJSON:      storage,
		Attributes:       map[string]string{"auth_provider": providerID, "auth_kind": "oauth"},
		Metadata:         meta,
		NextRefreshAfter: next,
	}
	return pluginapi.AuthLoginPollResponse{
		Status:  pluginapi.AuthLoginStatusSuccess,
		Message: "sign-in completed",
		Auth:    auth,
	}, nil
}

type accountIdentity struct {
	UID      string
	Name     string
	Username string
	OrgName  string
	Identity string
	TeamID   string
}

func friendlyAccountLabel(id accountIdentity, fallback string) string {
	base := firstNonEmpty(id.Name, id.Username)
	org := strings.TrimSpace(id.OrgName)
	switch {
	case base != "" && org != "" && !strings.EqualFold(base, org):
		return base + " · " + org
	case base != "":
		return base
	default:
		return firstNonEmpty(fallback, providerName)
	}
}

func (s *Service) fetchAccountIdentity(callbackID, origin, token string) accountIdentity {
	h := clientHeaders()
	h.Set("Authorization", "Bearer "+token)
	h.Set("Accept", "application/json")
	resp, err := s.doHTTP(callbackID, http.MethodGet, origin+"/api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing", h, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		return accountIdentity{}
	}
	return parseAccountIdentity(resp.Body)
}

func unwrapJSONObject(raw []byte) map[string]any {
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return nil
	}
	if data, ok := top["data"].(map[string]any); ok && data != nil {
		return data
	}
	return top
}

func firstMapString(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := m[k].(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func mapBool(m map[string]any, keys ...string) (bool, bool) {
	if m == nil {
		return false, false
	}
	for _, k := range keys {
		if b, ok := m[k].(bool); ok {
			return b, true
		}
	}
	return false, false
}

// parseAccountIdentity reads QwenWork account-context in both wrapped and bare shapes,
// matching QwenWorkCN.app's normalizeAccountContext and getIdentityFromUser.
func parseAccountIdentity(body []byte) accountIdentity {
	data := unwrapJSONObject(body)
	if data == nil {
		return accountIdentity{}
	}
	merged := make(map[string]any, len(data)+8)
	for k, v := range data {
		merged[k] = v
	}
	if u, ok := data["user"].(map[string]any); ok && u != nil {
		for k, v := range u {
			merged[k] = v
		}
	}

	userOrg, _ := merged["organization"].(map[string]any)
	dataOrg, _ := data["organization"].(map[string]any)

	isBiz, _ := mapBool(merged, "is_biz", "isBiz")
	orgID := firstNonEmpty(
		firstMapString(merged, "orgId", "organization_id", "organizationId"),
		firstMapString(userOrg, "org_id", "orgId", "id"),
		firstMapString(dataOrg, "org_id", "orgId", "id"),
	)
	teamID := firstNonEmpty(
		firstMapString(merged, "team_id", "teamId"),
		firstMapString(userOrg, "team_id", "teamId"),
		firstMapString(dataOrg, "team_id", "teamId"),
	)
	orgName := firstNonEmpty(
		firstMapString(userOrg, "name"),
		firstMapString(dataOrg, "name"),
	)
	ident := ""
	if isBiz && orgID != "" && teamID != "" {
		ident = "biz"
	} else {
		teamID = ""
	}
	return accountIdentity{
		UID:      firstMapString(merged, "id", "user_id", "uid"),
		Name:     firstMapString(merged, "name"),
		Username: firstMapString(merged, "username"),
		OrgName:  orgName,
		Identity: ident,
		TeamID:   teamID,
	}
}

func (s *Service) lookupSpent(refreshToken string, now time.Time) (spentRefresh, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := refreshToken
	var last spentRefresh
	found := false
	for i := 0; i < 16 && cur != ""; i++ {
		entry, ok := s.spent[cur]
		if !ok || now.Sub(entry.recordedAt) > keepSpentTTL {
			break
		}
		last = entry
		found = true
		if entry.refreshToken == "" || entry.refreshToken == cur {
			break
		}
		cur = entry.refreshToken
	}
	return last, found
}

func (s *Service) recordSpent(oldRefresh string, entry spentRefresh, now time.Time) {
	if oldRefresh == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spent == nil {
		s.spent = map[string]spentRefresh{}
	}
	for k, v := range s.spent {
		if now.Sub(v.recordedAt) > keepSpentTTL {
			delete(s.spent, k)
		}
	}
	entry.recordedAt = now
	s.spent[oldRefresh] = entry
}

func (s *Service) refreshAuth(req pluginapi.AuthRefreshRequest, callbackID string) (pluginapi.AuthRefreshResponse, error) {
	now := s.now()
	var doc CredentialFile
	if len(req.StorageJSON) == 0 || json.Unmarshal(req.StorageJSON, &doc) != nil {
		return pluginapi.AuthRefreshResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: invalid credential JSON", http.StatusBadRequest)
	}

	if doc.AuthKind == "local" || strings.TrimSpace(doc.RefreshToken) == "" {
		doc.UpdatedAt = now.UTC().Format(time.RFC3339)
		rawStorage, _ := json.Marshal(doc)
		next := now.Add(24 * time.Hour)
		auth := pluginapi.AuthData{
			Provider:         providerID,
			ID:               req.AuthID,
			Label:            firstNonEmpty(doc.Label, doc.DisplayName, providerName),
			Disabled:         doc.Disabled,
			StorageJSON:      rawStorage,
			Attributes:       map[string]string{"auth_provider": providerID, "auth_kind": firstNonEmpty(doc.AuthKind, "local")},
			Metadata:         map[string]any{"type": providerID, "auth_kind": firstNonEmpty(doc.AuthKind, "local"), "uid": doc.UID, "note": doc.Note},
			NextRefreshAfter: next,
		}
		return pluginapi.AuthRefreshResponse{Auth: auth, NextRefreshAfter: next}, nil
	}

	// Serialize refresh calls so a single-use refresh token is never spent twice concurrently.
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	oldRefresh := strings.TrimSpace(doc.RefreshToken)
	if prior, ok := s.lookupSpent(oldRefresh, now); ok && prior.token != "" {
		doc.Token = prior.token
		if prior.refreshToken != "" {
			doc.RefreshToken = prior.refreshToken
		}
		if prior.expiresAt != "" {
			doc.ExpiresAt = prior.expiresAt
		}
		if prior.refreshExpiresAt != "" {
			doc.RefreshExpiresAt = prior.refreshExpiresAt
		}
		doc.UpdatedAt = now.UTC().Format(time.RFC3339)
		rawStorage, _ := json.Marshal(doc)
		next := nextRefreshAfterRenewal(doc.ExpiresAt, now)
		auth := pluginapi.AuthData{
			Provider:         providerID,
			ID:               req.AuthID,
			Label:            firstNonEmpty(doc.Label, doc.DisplayName, providerName),
			Disabled:         doc.Disabled,
			StorageJSON:      rawStorage,
			Attributes:       map[string]string{"auth_provider": providerID, "auth_kind": "oauth"},
			Metadata:         map[string]any{"type": providerID, "auth_kind": "oauth", "uid": doc.UID, "note": doc.Note},
			NextRefreshAfter: next,
		}
		return pluginapi.AuthRefreshResponse{Auth: auth, NextRefreshAfter: next}, nil
	}

	origin := strings.TrimRight(firstNonEmpty(doc.Origin, defaultOrigin), "/")
	validatedOrigin, err := s.Policy.ValidateOrigin(s.ctx, origin)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, err
	}

	refreshBody := map[string]any{
		"refresh_token": oldRefresh,
	}
	if validatedOrigin == defaultOrigin {
		refreshBody["client_id"] = oauthClientID
		refreshBody["redirect_uri"] = oauthRedirect
	}
	// Biz accounts must refresh with target="biz" and team_id to prevent downgrading into a personal token.
	if doc.Identity == "biz" && strings.TrimSpace(doc.TeamID) != "" {
		refreshBody["target"] = "biz"
		refreshBody["team_id"] = strings.TrimSpace(doc.TeamID)
	} else {
		refreshBody["target"] = "c"
	}
	payload, _ := json.Marshal(refreshBody)
	h := clientHeaders()
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	resp, err := s.doHTTP(callbackID, http.MethodPost, validatedOrigin+"/api/v1/deviceToken/refresh", h, payload)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return pluginapi.AuthRefreshResponse{}, fault("reauth_required", "qwenwork: refresh token expired or revoked; sign in again", http.StatusUnauthorized)
	}
	if resp.StatusCode != http.StatusOK {
		return pluginapi.AuthRefreshResponse{}, fault("refresh_failed", fmt.Sprintf("qwenwork: token refresh failed (HTTP %d)", resp.StatusCode), http.StatusBadGateway)
	}

	var out struct {
		Token            string `json:"token"`
		DeviceToken      string `json:"device_token"`
		RefreshToken     string `json:"refresh_token"`
		ExpiresAt        string `json:"expires_at"`
		ExpiresIn        int64  `json:"expires_in"`
		RefreshExpiresAt string `json:"refresh_token_expires_at"`
	}
	if json.Unmarshal(resp.Body, &out) != nil {
		return pluginapi.AuthRefreshResponse{}, fault("refresh_failed", "qwenwork: malformed token refresh response", http.StatusBadGateway)
	}
	token := firstNonEmpty(out.Token, out.DeviceToken)
	if !safeToken(token) {
		return pluginapi.AuthRefreshResponse{}, fault("refresh_failed", "qwenwork: refresh response missing valid token", http.StatusBadGateway)
	}
	if out.RefreshToken != "" {
		if !safeToken(out.RefreshToken) {
			return pluginapi.AuthRefreshResponse{}, fault("refresh_failed", "qwenwork: refresh response returned invalid refresh_token", http.StatusBadGateway)
		}
		doc.RefreshToken = out.RefreshToken
	}
	doc.Token = token
	doc.ExpiresAt = resolveDeviceExpiresAt(out.ExpiresAt, out.ExpiresIn, now)
	if out.RefreshExpiresAt != "" {
		doc.RefreshExpiresAt = out.RefreshExpiresAt
	}
	doc.UpdatedAt = now.UTC().Format(time.RFC3339)

	s.recordSpent(oldRefresh, spentRefresh{
		token:            doc.Token,
		refreshToken:     doc.RefreshToken,
		expiresAt:        doc.ExpiresAt,
		refreshExpiresAt: doc.RefreshExpiresAt,
	}, now)

	rawStorage, _ := json.Marshal(doc)
	next := nextRefreshAfterRenewal(doc.ExpiresAt, now)
	auth := pluginapi.AuthData{
		Provider:         providerID,
		ID:               req.AuthID,
		Label:            firstNonEmpty(doc.Label, doc.DisplayName, providerName),
		Disabled:         doc.Disabled,
		StorageJSON:      rawStorage,
		Attributes:       map[string]string{"auth_provider": providerID, "auth_kind": "oauth"},
		Metadata:         map[string]any{"type": providerID, "auth_kind": "oauth", "uid": doc.UID, "note": doc.Note},
		NextRefreshAfter: next,
	}
	return pluginapi.AuthRefreshResponse{Auth: auth, NextRefreshAfter: next}, nil
}

func parseExpiryTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
		if n < 1e12 {
			return time.Unix(n, 0).UTC(), true
		}
		return time.UnixMilli(n).UTC(), true
	}
	return time.Time{}, false
}

func resolveDeviceExpiresAt(expiresAt string, expiresIn int64, now time.Time) string {
	if t, ok := parseExpiryTime(expiresAt); ok {
		return t.UTC().Format(time.RFC3339)
	}
	if expiresIn > 0 {
		return now.Add(time.Duration(expiresIn) * time.Second).UTC().Format(time.RFC3339)
	}
	return now.Add(24 * time.Hour).UTC().Format(time.RFC3339)
}

// nextRefreshAt schedules renewal 10 minutes before expiry. If the token is already expired or
// within the lead window, it returns now so the host refreshes immediately rather than deferring.
func nextRefreshAt(expiresAt string, now time.Time) time.Time {
	if t, ok := parseExpiryTime(expiresAt); ok {
		next := t.Add(-10 * time.Minute)
		if next.After(now) {
			return next
		}
		return now
	}
	return now.Add(50 * time.Minute)
}

func nextRefreshAfterRenewal(expiresAt string, now time.Time) time.Time {
	next := nextRefreshAt(expiresAt, now)
	minNext := now.Add(time.Minute)
	if next.Before(minNext) {
		return minNext
	}
	return next
}
