package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	defaultOrigin      = "https://gateway.qwenwork.cn"
	oauthClientID      = "e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb"
	oauthRedirect      = "qwenwork-cn://"
	intlOrigin         = "https://gateway.qwenwork.ai"
	intlDeviceClientID = "cc65e5fc-05bd-4f5d-a4e8-0df19aa3d75a"
	intlDeviceRedirect = "qwenwork://"
	clientVersion      = "1.2.1"
	releaseVersion     = "1.2.1-26092107"
	clientBuild        = "26092107"
	refreshLeadSeconds = 600 // 10 minutes; enables CPA's auto-refresh loop for plugin providers
)

type siteProfile struct {
	ProviderID     string
	ProviderName   string
	Origin         string
	DeviceClientID string
	DeviceRedirect string
	SupportsLocal  bool
}

var (
	siteCN = siteProfile{
		ProviderID:     providerID,
		ProviderName:   providerName,
		Origin:         defaultOrigin,
		DeviceClientID: oauthClientID,
		DeviceRedirect: oauthRedirect,
		SupportsLocal:  true,
	}
	siteIntl = siteProfile{
		ProviderID:     providerIntlID,
		ProviderName:   providerIntlName,
		Origin:         intlOrigin,
		DeviceClientID: intlDeviceClientID,
		DeviceRedirect: intlDeviceRedirect,
		SupportsLocal:  false,
	}
)

func (p siteProfile) staticModels() []modelDef {
	if p.ProviderID == providerIntlID {
		return intlStaticModelDefs
	}
	return staticModelDefs
}

func supportedProviders() []string {
	return []string{providerID, providerIntlID}
}

func siteForProvider(id string) (siteProfile, bool) {
	switch strings.TrimSpace(id) {
	case providerID:
		return siteCN, true
	case providerIntlID:
		return siteIntl, true
	default:
		return siteProfile{}, false
	}
}

func siteForOrigin(origin string) (siteProfile, bool) {
	switch strings.TrimRight(strings.TrimSpace(origin), "/") {
	case defaultOrigin:
		return siteCN, true
	case intlOrigin:
		return siteIntl, true
	default:
		return siteProfile{}, false
	}
}

func hasExplicitProvider(doc CredentialFile) bool {
	return strings.TrimSpace(doc.Type) != "" || strings.TrimSpace(doc.Provider) != "" || strings.TrimSpace(doc.OAuthProvider) != ""
}

func siteForDoc(doc CredentialFile, fallbackProvider string) (siteProfile, bool) {
	for _, raw := range []string{doc.Type, doc.Provider, doc.OAuthProvider} {
		if site, ok := siteForProvider(raw); ok {
			return site, true
		}
	}
	if hasExplicitProvider(doc) {
		return siteProfile{}, false
	}
	return siteForProvider(fallbackProvider)
}

func resolveDocSite(doc CredentialFile, fallbackProvider string) (siteProfile, bool) {
	if site, ok := siteForDoc(doc, fallbackProvider); ok {
		return site, true
	}
	if hasExplicitProvider(doc) {
		return siteProfile{}, false
	}
	if site, ok := siteForOrigin(doc.Origin); ok {
		return site, true
	}
	return siteCN, true
}

// CredentialFile is the on-disk JSON shape stored in CPA/OMC auth files and accepted on import.
type CredentialFile struct {
	Type             string   `json:"type"`
	Provider         string   `json:"provider,omitempty"`
	OAuthProvider    string   `json:"oauth_provider,omitempty"`
	AuthKind         string   `json:"auth_kind,omitempty"`
	AccountID        string   `json:"account_id,omitempty"`
	Disabled         bool     `json:"disabled,omitempty"`
	ExcludedModels   []string `json:"excluded_models,omitempty"`
	UpdatedAt        string   `json:"updated_at,omitempty"`
	Token            string   `json:"token,omitempty"`
	RefreshToken     string   `json:"refresh_token,omitempty"`
	ExpiresAt        string   `json:"expires_at,omitempty"`
	RefreshExpiresAt string   `json:"refresh_token_expires_at,omitempty"`
	MachineID        string   `json:"machine_id,omitempty"`
	UID              string   `json:"uid,omitempty"`
	Identity         string   `json:"identity,omitempty"`
	TeamID           string   `json:"team_id,omitempty"`
	Label            string   `json:"label,omitempty"`
	Name             string   `json:"name,omitempty"`
	DisplayName      string   `json:"display_name,omitempty"`
	KeySource        string   `json:"key_source,omitempty"`
	Note             string   `json:"note,omitempty"`
	AuthDir          string   `json:"auth_dir,omitempty"`
	Origin           string   `json:"origin,omitempty"`
}

// ResolvedCredential holds the runtime bearer token and validated origin for a single request.
type ResolvedCredential struct {
	Provider     string
	Token        string
	RefreshToken string
	Origin       string
	UID          string
	Label        string
	Email        string
	MachineID    string
	AuthKind     string
	Disabled     bool
}

func (c ResolvedCredential) cacheKey() string {
	sum := sha256.Sum256([]byte(c.Origin + "\x00" + c.Token))
	return hex.EncodeToString(sum[:12])
}

func safeToken(v string) bool {
	return v != "" && strings.TrimSpace(v) == v && !strings.ContainsAny(v, "\r\n\t ")
}

func validAccountID(id string) bool {
	if len(id) == 0 || len(id) > 160 {
		return false
	}
	for _, ch := range id {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.') {
			return false
		}
	}
	return id != "." && id != ".." && !strings.Contains(id, "..")
}

func (s *Service) parseAuth(r pluginapi.AuthParseRequest) (pluginapi.AuthParseResponse, error) {
	var doc CredentialFile
	if len(r.RawJSON) == 0 || json.Unmarshal(r.RawJSON, &doc) != nil {
		return pluginapi.AuthParseResponse{}, nil
	}
	site, ok := siteForDoc(doc, "")
	if !ok {
		return pluginapi.AuthParseResponse{}, nil
	}
	if reqProv := strings.TrimSpace(r.Provider); reqProv != "" && reqProv != site.ProviderID {
		return pluginapi.AuthParseResponse{}, nil
	}

	kind := strings.TrimSpace(doc.AuthKind)
	if kind == "" {
		if strings.TrimSpace(doc.Token) != "" {
			kind = "oauth"
		} else if strings.TrimSpace(doc.AuthDir) != "" || strings.EqualFold(doc.KeySource, "local") {
			kind = "local"
		}
	}
	if kind != "oauth" && kind != "local" {
		return pluginapi.AuthParseResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: unsupported credential auth_kind", http.StatusBadRequest)
	}
	if kind == "local" && !site.SupportsLocal {
		return pluginapi.AuthParseResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: local auth_kind is not supported for "+site.ProviderID, http.StatusBadRequest)
	}
	if kind == "oauth" && !safeToken(doc.Token) {
		return pluginapi.AuthParseResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: credential missing valid token", http.StatusBadRequest)
	}
	if doc.RefreshToken != "" && !safeToken(doc.RefreshToken) {
		return pluginapi.AuthParseResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: credential has invalid refresh_token", http.StatusBadRequest)
	}
	if origin := strings.TrimSpace(doc.Origin); origin != "" {
		if _, err := s.Policy.ValidateOrigin(s.ctx, origin); err != nil {
			return pluginapi.AuthParseResponse{}, err
		}
	}

	id := strings.TrimSpace(r.FileName)
	if id == "" {
		uid := strings.TrimSpace(doc.UID)
		if uid == "" {
			uid = strings.TrimSpace(doc.AccountID)
		}
		if kind == "local" && uid == "" {
			uid = "local"
		}
		if uid != "" {
			if !validAccountID(uid) {
				return pluginapi.AuthParseResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: unsafe account identifier", http.StatusBadRequest)
			}
			if strings.HasPrefix(uid, site.ProviderID+"-") {
				id = uid + ".json"
			} else {
				id = site.ProviderID + "-" + uid + ".json"
			}
		} else {
			id = site.ProviderID + "-" + shortTokenHash(doc.Token) + ".json"
		}
	}

	label := firstNonEmpty(doc.Label, doc.DisplayName, doc.Name, doc.UID, id)
	next := time.Time{}
	if kind == "oauth" && doc.RefreshToken != "" {
		next = nextRefreshAt(doc.ExpiresAt, s.now())
	} else {
		next = s.now().Add(24 * time.Hour)
	}

	attrs, meta := buildAuthAttributesAndMetadata(site, doc, kind, label, "")
	auth := pluginapi.AuthData{
		Provider:         site.ProviderID,
		ID:               id,
		FileName:         r.FileName,
		Label:            label,
		Disabled:         doc.Disabled,
		StorageJSON:      r.RawJSON,
		Attributes:       attrs,
		Metadata:         meta,
		NextRefreshAfter: next,
	}
	return pluginapi.AuthParseResponse{Handled: true, Auth: auth}, nil
}

// buildAuthAttributesAndMetadata populates the scheduling metadata keys that CLIProxyAPI's
// auto_refresh_loop reads (refresh_interval_seconds, expires_at, last_refresh) so plugin
// OAuth credentials are refreshed proactively without relying on built-in provider leads.
func buildAuthAttributesAndMetadata(site siteProfile, doc CredentialFile, kind, label, orgName string) (map[string]string, map[string]any) {
	attrs := map[string]string{
		"auth_provider": site.ProviderID,
		"auth_kind":     kind,
	}
	meta := map[string]any{
		"type":      site.ProviderID,
		"auth_kind": kind,
		"uid":       doc.UID,
		"label":     label,
	}
	if doc.Note != "" {
		meta["note"] = doc.Note
	}
	if orgName != "" {
		meta["org"] = orgName
	}
	if kind == "oauth" && strings.TrimSpace(doc.RefreshToken) != "" {
		attrs["refresh_interval_seconds"] = "600"
		meta["refresh_interval_seconds"] = refreshLeadSeconds
		if exp := strings.TrimSpace(doc.ExpiresAt); exp != "" {
			meta["expires_at"] = exp
		}
		if updated := strings.TrimSpace(doc.UpdatedAt); updated != "" {
			meta["last_refresh"] = updated
		}
	}
	return attrs, meta
}

func (s *Service) resolveCredential(raw []byte, fallbackProvider string) (ResolvedCredential, error) {
	var doc CredentialFile
	if len(raw) == 0 || json.Unmarshal(raw, &doc) != nil {
		return ResolvedCredential{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: invalid credential JSON", http.StatusBadRequest)
	}
	site, ok := resolveDocSite(doc, fallbackProvider)
	if !ok {
		return ResolvedCredential{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: unexpected credential provider", http.StatusBadRequest)
	}
	if doc.Disabled {
		return ResolvedCredential{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: credential is disabled", http.StatusForbidden)
	}

	cfg := s.config()
	origin := strings.TrimRight(strings.TrimSpace(doc.Origin), "/")
	if origin == "" {
		origin = site.Origin
	}

	token := strings.TrimSpace(doc.Token)
	refresh := strings.TrimSpace(doc.RefreshToken)
	kind := strings.TrimSpace(doc.AuthKind)
	if kind == "" {
		if token != "" {
			kind = "oauth"
		} else {
			kind = "local"
		}
	}
	if kind == "local" && !site.SupportsLocal {
		return ResolvedCredential{}, fault("invalid_auth", "qwenwork: local client auth is not supported for "+site.ProviderID, http.StatusBadRequest)
	}

	if token == "" {
		if kind != "local" {
			return ResolvedCredential{}, fault("invalid_auth", "qwenwork: credential has no access token", http.StatusUnauthorized)
		}
		dir := firstNonEmpty(doc.AuthDir, cfg.AuthDir)
		if dir == "" {
			return ResolvedCredential{}, fault("invalid_auth", "qwenwork: local client auth_dir is not configured", http.StatusUnauthorized)
		}
		localDoc, err := readLocalAuth(dir)
		if err != nil {
			return ResolvedCredential{}, fault("invalid_auth", "qwenwork: "+err.Error(), http.StatusUnauthorized)
		}
		token = strings.TrimSpace(localDoc.Token)
		refresh = strings.TrimSpace(localDoc.RefreshToken)
		if strings.TrimSpace(localDoc.Endpoints.APIOrigin) != "" {
			origin = strings.TrimRight(strings.TrimSpace(localDoc.Endpoints.APIOrigin), "/")
		}
	}

	if kind == "oauth" && refresh != "" {
		if prior, ok := s.lookupSpent(refresh, s.now()); ok && prior.token != "" {
			token = prior.token
			if prior.refreshToken != "" {
				refresh = prior.refreshToken
			}
		}
	}

	if !safeToken(token) {
		return ResolvedCredential{}, fault("invalid_auth", "qwenwork: invalid access token", http.StatusUnauthorized)
	}
	validatedOrigin, err := s.Policy.ValidateOrigin(s.ctx, origin)
	if err != nil {
		return ResolvedCredential{}, err
	}
	return ResolvedCredential{
		Provider:     site.ProviderID,
		Token:        token,
		RefreshToken: refresh,
		Origin:       validatedOrigin,
		UID:          strings.TrimSpace(doc.UID),
		Label:        firstNonEmpty(doc.Label, doc.DisplayName, doc.Name),
		MachineID:    strings.TrimSpace(doc.MachineID),
		AuthKind:     kind,
		Disabled:     doc.Disabled,
	}, nil
}

type ipResolver func(context.Context, string) ([]net.IPAddr, error)

// HostPolicy enforces HTTPS, trusted domain allowlists, and non-private DNS resolution.
type HostPolicy struct {
	Allow       []string
	Resolve     ipResolver
	SkipResolve bool
}

func (p HostPolicy) ValidateOrigin(ctx context.Context, rawURL string) (string, error) {
	return p.validate(ctx, rawURL, []string{"qwenwork.cn", "qwenwork.ai"})
}

func (p HostPolicy) ValidateMaaSBase(ctx context.Context, rawURL string) (string, error) {
	return p.validate(ctx, rawURL, []string{"qwenwork.cn", "qwenwork.ai", "aliyuncs.com", "aliyun.com", "alibabacloud.com"})
}

func (p HostPolicy) validate(ctx context.Context, rawURL string, suffixes []string) (string, error) {
	fail := func() (string, error) {
		return "", fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: untrusted upstream host", http.StatusBadRequest)
	}
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return fail()
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fail()
	}
	if u.Port() != "" && u.Port() != "443" {
		return fail()
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.HasSuffix(host, ".") || net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fail()
	}
	trusted := false
	for _, s := range suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			trusted = true
			break
		}
	}
	if !trusted {
		for _, allowed := range p.Allow {
			if host == strings.ToLower(strings.TrimSpace(allowed)) {
				trusted = true
				break
			}
		}
	}
	if !trusted {
		return fail()
	}
	if !p.SkipResolve {
		resolve := p.Resolve
		if resolve == nil {
			resolve = net.DefaultResolver.LookupIPAddr
		}
		ips, err := resolve(ctx, host)
		if err != nil || len(ips) == 0 {
			return fail()
		}
		for _, ip := range ips {
			if !ip.IP.IsGlobalUnicast() || ip.IP.IsPrivate() || ip.IP.IsLoopback() || ip.IP.IsLinkLocalUnicast() || ip.IP.IsUnspecified() {
				return fail()
			}
		}
	}
	cleanPath := strings.TrimRight(u.Path, "/")
	return "https://" + host + cleanPath, nil
}

func clientPlatform() string {
	if runtime.GOOS == "windows" {
		return "win32"
	}
	return runtime.GOOS
}

func clientArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "386":
		return "ia32"
	default:
		return runtime.GOARCH
	}
}

func clientHeaders() http.Header {
	h := http.Header{}
	h.Set("X-QwenWork-Version", clientVersion)
	h.Set("X-QwenWork-Release-Version", releaseVersion)
	h.Set("X-QwenWork-Build", clientBuild)
	h.Set("X-QwenWork-Platform", clientPlatform())
	h.Set("X-QwenWork-Arch", clientArch())
	h.Set("X-QwenWork-Channel", "stable")
	h.Set("X-Request-Id", newUUID())
	h.Set("User-Agent", "qoderwork/"+clientVersion)
	return h
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func shortTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:6])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
