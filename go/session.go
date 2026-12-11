package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const sessionRefreshLead = 60 * time.Second

type sessionTicket struct {
	AccessToken string
	BaseURL     string
	ExpiresAt   time.Time
}

func (s *Service) ensureSession(callbackID string, cred ResolvedCredential) (*sessionTicket, error) {
	key := cred.cacheKey()
	now := s.now()

	s.mu.Lock()
	if cached := s.sessions[key]; cached != nil && now.Before(cached.ExpiresAt.Add(-sessionRefreshLead)) {
		copyTicket := *cached
		s.mu.Unlock()
		return &copyTicket, nil
	}
	s.mu.Unlock()

	h := clientHeaders()
	h.Set("Authorization", "Bearer "+cred.Token)
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	resp, err := s.doHTTP(callbackID, http.MethodPost, cred.Origin+"/api/desktop-sessions", h, []byte("{}"))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fault("invalid_auth", "qwenwork: session exchange rejected; sign in again", http.StatusUnauthorized)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fault("upstream_error", fmt.Sprintf("qwenwork: desktop session exchange failed (HTTP %d)", resp.StatusCode), http.StatusBadGateway)
	}

	var out struct {
		AccessToken string `json:"access_token"`
		BaseURL     string `json:"base_url"`
		ExpiresAtMS int64  `json:"expires_at_ms"`
		TTLMS       int64  `json:"ttl_ms"`
	}
	if json.Unmarshal(resp.Body, &out) != nil {
		return nil, fault("upstream_error", "qwenwork: malformed desktop session response", http.StatusBadGateway)
	}
	if !safeToken(out.AccessToken) || strings.TrimSpace(out.BaseURL) == "" {
		return nil, fault("upstream_error", "qwenwork: desktop session missing access_token or base_url", http.StatusBadGateway)
	}
	validatedBase, err := s.Policy.ValidateMaaSBase(s.ctx, out.BaseURL)
	if err != nil {
		return nil, err
	}

	exp := now.Add(2 * time.Hour)
	if out.ExpiresAtMS > 0 {
		exp = time.UnixMilli(out.ExpiresAtMS)
	} else if out.TTLMS > 0 {
		exp = now.Add(time.Duration(out.TTLMS) * time.Millisecond)
	}

	ticket := &sessionTicket{
		AccessToken: out.AccessToken,
		BaseURL:     validatedBase,
		ExpiresAt:   exp,
	}
	s.mu.Lock()
	s.sessions[key] = ticket
	s.mu.Unlock()
	copyTicket := *ticket
	return &copyTicket, nil
}

func (s *Service) invalidateSession(cred ResolvedCredential) {
	s.mu.Lock()
	delete(s.sessions, cred.cacheKey())
	s.mu.Unlock()
}
