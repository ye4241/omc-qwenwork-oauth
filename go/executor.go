package main

import (
	"bytes"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type executorRPCRequest struct {
	pluginapi.ExecutorRequest
	Callback string `json:"host_callback_id"`
	StreamID string `json:"stream_id"`
}

type upstreamStream struct {
	Status  int         `json:"status_code"`
	Headers http.Header `json:"headers"`
	ID      string      `json:"stream_id"`
}

type streamChunk struct {
	Payload []byte `json:"payload"`
	Error   string `json:"error"`
	Done    bool   `json:"done"`
}

func (s *Service) openUpstreamStream(callbackID, url string, headers http.Header, body []byte) (upstreamStream, error) {
	if s.RPC == nil {
		return upstreamStream{}, fault("transport_error", "qwenwork: host HTTP stream callback unavailable", http.StatusServiceUnavailable)
	}
	raw, err := s.RPC(pluginabi.MethodHostHTTPDoStream, map[string]any{
		"host_callback_id": callbackID,
		"method":           http.MethodPost,
		"url":              url,
		"headers":          headers,
		"body":             body,
	})
	if err != nil {
		return upstreamStream{}, classifyTransportError(err)
	}
	var up upstreamStream
	if json.Unmarshal(raw, &up) != nil || up.ID == "" {
		return upstreamStream{}, fault("upstream_error", "qwenwork: invalid upstream stream handle", http.StatusBadGateway)
	}
	return up, nil
}

func (s *Service) readUpstreamStream(id string) (streamChunk, error) {
	raw, err := s.RPC(pluginabi.MethodHostHTTPStreamRead, map[string]string{"stream_id": id})
	if err != nil {
		return streamChunk{}, err
	}
	var chunk streamChunk
	if err := json.Unmarshal(raw, &chunk); err != nil {
		return streamChunk{}, err
	}
	return chunk, nil
}

func (s *Service) closeUpstreamStream(id string) {
	if s.RPC == nil || id == "" {
		return
	}
	_, _ = s.RPC(pluginabi.MethodHostHTTPStreamClose, map[string]string{"stream_id": id})
}

func (s *Service) releaseUpstreamStream(id string) {
	s.closeUpstreamStream(id)
	s.mu.Lock()
	delete(s.streams, id)
	s.mu.Unlock()
}

func isAuthStatus(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func (s *Service) readStreamErrorBody(id string) []byte {
	var buf []byte
	for len(buf) < maxStreamErrBytes {
		chunk, err := s.readUpstreamStream(id)
		if err != nil {
			break
		}
		if len(chunk.Payload) > 0 {
			remain := maxStreamErrBytes - len(buf)
			if len(chunk.Payload) > remain {
				buf = append(buf, chunk.Payload[:remain]...)
				break
			}
			buf = append(buf, chunk.Payload...)
		}
		if chunk.Error != "" || chunk.Done {
			break
		}
	}
	return buf
}

func (s *Service) prepareExecutionBody(req executorRPCRequest, stream bool) (ResolvedCredential, string, map[string]any, error) {
	if req.Format != "" && req.Format != "openai" && req.Format != "chat-completions" {
		return ResolvedCredential{}, "", nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: only OpenAI Chat Completions is supported", http.StatusBadRequest)
	}
	cfg := s.config()
	clean := strings.TrimSpace(cleanModelName(req.Model, cfg.ModelPrefix))
	if clean == "" || strings.ContainsAny(clean, "\r\n\t ") {
		return ResolvedCredential{}, "", nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: invalid model", http.StatusBadRequest)
	}

	payload := req.Payload
	if len(payload) == 0 {
		payload = req.OriginalRequest
	}
	if len(payload) == 0 {
		return ResolvedCredential{}, "", nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: empty request payload", http.StatusBadRequest)
	}
	var body map[string]any
	if err := json.Unmarshal(payload, &body); err != nil || body == nil {
		return ResolvedCredential{}, "", nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: payload must be a JSON object", http.StatusBadRequest)
	}
	cred, err := s.resolveCredential(req.StorageJSON, req.AuthProvider)
	if err != nil {
		return ResolvedCredential{}, "", nil, err
	}
	body["model"] = clean
	body["stream"] = stream
	if isKimiModel(clean) {
		padKimiToolCallContent(body)
	}
	s.applyKnownToolRefFixes(body, refModelKey(cred.Provider, clean))
	return cred, clean, body, nil
}

func (s *Service) prepareExecution(req executorRPCRequest, stream bool) (ResolvedCredential, string, []byte, error) {
	cred, clean, body, err := s.prepareExecutionBody(req, stream)
	if err != nil {
		return ResolvedCredential{}, "", nil, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return ResolvedCredential{}, "", nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: failed to encode request payload", http.StatusBadRequest)
	}
	return cred, clean, raw, nil
}

func (s *Service) resolveExecutionBase(ticket *sessionTicket) (string, error) {
	override := strings.TrimSpace(s.config().BaseURL)
	if override != "" {
		return s.Policy.ValidateMaaSBase(s.ctx, override)
	}
	return ticket.BaseURL, nil
}

func (s *Service) execute(req executorRPCRequest) (pluginapi.ExecutorResponse, error) {
	cred, cleanModel, body, err := s.prepareExecutionBody(req, false)
	if err != nil {
		return pluginapi.ExecutorResponse{}, err
	}
	modelKey := refModelKey(cred.Provider, cleanModel)
	authRetried := false
	mended := 0

	for {
		rawBody, err := json.Marshal(body)
		if err != nil {
			return pluginapi.ExecutorResponse{}, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: failed to encode request payload", http.StatusBadRequest)
		}
		ticket, err := s.ensureSession(req.Callback, cred)
		if err != nil {
			return pluginapi.ExecutorResponse{}, err
		}
		base, err := s.resolveExecutionBase(ticket)
		if err != nil {
			return pluginapi.ExecutorResponse{}, err
		}
		h := http.Header{
			"Authorization":   {"Bearer " + ticket.AccessToken},
			"Content-Type":    {"application/json"},
			"Accept":          {"application/json"},
			"Accept-Encoding": {"identity"},
		}
		resp, err := s.doHTTP(req.Callback, http.MethodPost, base+"/v1/chat/completions", h, rawBody)
		if err != nil {
			return pluginapi.ExecutorResponse{}, err
		}
		if isAuthStatus(resp.StatusCode) && !authRetried {
			authRetried = true
			s.invalidateSession(cred)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if !isAuthStatus(resp.StatusCode) && mended < 2 && s.mendToolRefs(resp.Body, body, modelKey) {
				mended++
				continue
			}
			return pluginapi.ExecutorResponse{}, s.classifyUpstreamError(resp.StatusCode, resp.Headers)
		}
		normalized := normalizeResponseModel(resp.Body, cleanModel)
		outHeaders := http.Header{"Content-Type": {"application/json"}}
		if ct := resp.Headers.Get("Content-Type"); ct != "" {
			outHeaders.Set("Content-Type", ct)
		}
		return pluginapi.ExecutorResponse{Payload: normalized, Headers: outHeaders}, nil
	}
}

func (s *Service) executeStream(req executorRPCRequest) (map[string]any, error) {
	streamID := strings.TrimSpace(req.StreamID)
	if streamID == "" {
		return nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: output stream_id is required", http.StatusBadRequest)
	}
	cred, cleanModel, body, err := s.prepareExecutionBody(req, true)
	if err != nil {
		return nil, err
	}
	modelKey := refModelKey(cred.Provider, cleanModel)

	var up upstreamStream
	authRetried := false
	mended := 0
	for {
		rawBody, err := json.Marshal(body)
		if err != nil {
			return nil, fault(pluginabi.ErrorCodeRequestScoped, "qwenwork: failed to encode request payload", http.StatusBadRequest)
		}
		ticket, err := s.ensureSession(req.Callback, cred)
		if err != nil {
			return nil, err
		}
		base, err := s.resolveExecutionBase(ticket)
		if err != nil {
			return nil, err
		}
		h := http.Header{
			"Authorization":   {"Bearer " + ticket.AccessToken},
			"Content-Type":    {"application/json"},
			"Accept":          {"text/event-stream"},
			"Accept-Encoding": {"identity"},
		}
		cand, err := s.openUpstreamStream(req.Callback, base+"/v1/chat/completions", h, rawBody)
		if err != nil {
			return nil, err
		}
		if isAuthStatus(cand.Status) && !authRetried {
			s.closeUpstreamStream(cand.ID)
			authRetried = true
			s.invalidateSession(cred)
			continue
		}
		if cand.Status < 200 || cand.Status >= 300 {
			var errBody []byte
			if !isAuthStatus(cand.Status) && mended < 2 && toolsMayHaveRef(body) {
				errBody = s.readStreamErrorBody(cand.ID)
			}
			s.closeUpstreamStream(cand.ID)
			if len(errBody) > 0 && s.mendToolRefs(errBody, body, modelKey) {
				mended++
				continue
			}
			return nil, s.classifyUpstreamError(cand.Status, cand.Headers)
		}
		up = cand
		break
	}

	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		s.closeUpstreamStream(up.ID)
		return nil, fault("upstream_error", "qwenwork: plugin is shutting down", http.StatusServiceUnavailable)
	}
	s.streams[up.ID] = true
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		streamErr := s.pumpSSE(up.ID, streamID, cleanModel)
		closeReq := map[string]any{"stream_id": streamID}
		if streamErr != nil {
			closeReq["error"] = streamErr.Error()
			closeReq["error_detail"] = asABI(streamErr)
		}
		_, _ = s.RPC(pluginabi.MethodHostStreamClose, closeReq)
	}()

	headers := http.Header{
		"Content-Type":  {"text/event-stream"},
		"Cache-Control": {"no-cache"},
		"Connection":    {"keep-alive"},
	}
	return map[string]any{"headers": headers}, nil
}

func (s *Service) pumpSSE(upstreamID, downstreamID, responseModel string) error {
	defer s.releaseUpstreamStream(upstreamID)
	var pending []byte
	for {
		chunk, err := s.readUpstreamStream(upstreamID)
		if err != nil {
			return classifyTransportError(err)
		}
		if len(chunk.Payload) > 0 {
			pending = append(pending, chunk.Payload...)
			if len(pending) > 8<<20 {
				return fault("upstream_error", "qwenwork: SSE line exceeds maximum size", http.StatusBadGateway)
			}
			for {
				idx := bytes.IndexByte(pending, '\n')
				if idx < 0 {
					break
				}
				line := pending[:idx+1]
				pending = pending[idx+1:]
				outLine := normalizeSSELineResponseModel(line, responseModel)
				if err := s.emitStreamChunk(downstreamID, outLine); err != nil {
					return err
				}
			}
		}
		if chunk.Error != "" {
			return fault("upstream_error", "qwenwork: upstream stream interrupted", http.StatusBadGateway)
		}
		if chunk.Done {
			if len(pending) > 0 {
				outLine := normalizeSSELineResponseModel(pending, responseModel)
				if err := s.emitStreamChunk(downstreamID, outLine); err != nil {
					return err
				}
			}
			return nil
		}
	}
}

func (s *Service) classifyUpstreamError(status int, h http.Header) *pluginabi.Error {
	retryAfter := retryAfterSeconds(h, s.now())
	code := "upstream_error"
	message := "qwenwork: upstream returned HTTP " + strconv.Itoa(status)
	switch {
	case isAuthStatus(status):
		code = "invalid_auth"
		message = "qwenwork: upstream authentication rejected (HTTP " + strconv.Itoa(status) + ")"
	case status == http.StatusTooManyRequests:
		code = pluginabi.ErrorCodeTransientRateLimit
		message = "qwenwork: upstream rate limit exceeded (HTTP 429)"
	case status == http.StatusBadRequest || status == http.StatusNotFound || status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity:
		code = pluginabi.ErrorCodeRequestScoped
	}
	return &pluginabi.Error{
		Code:              code,
		Message:           message,
		HTTPStatus:        status,
		RetryAfterSeconds: retryAfter,
		Retryable:         status == http.StatusTooManyRequests || status >= http.StatusInternalServerError,
	}
}

func retryAfterSeconds(h http.Header, now time.Time) int {
	if h == nil {
		return 0
	}
	val := strings.TrimSpace(h.Get("Retry-After"))
	if val == "" {
		return 0
	}
	if n, err := strconv.Atoi(val); err == nil && n > 0 {
		return n
	}
	if t, err := http.ParseTime(val); err == nil && t.After(now) {
		return int(math.Ceil(t.Sub(now).Seconds()))
	}
	return 0
}

func isKimiModel(model string) bool {
	lower := strings.ToLower(strings.TrimSpace(model))
	return strings.HasPrefix(lower, "kmodel") || strings.Contains(lower, "kimi")
}

// padKimiToolCallContent fills empty assistant content on tool_calls turns with a single space,
// working around QwenWork's Kimi upstream returning HTTP 400 on call-only turns.
func padKimiToolCallContent(body map[string]any) {
	msgs, ok := body["messages"].([]any)
	if !ok {
		return
	}
	for _, item := range msgs {
		m, ok := item.(map[string]any)
		if !ok || m["role"] != "assistant" {
			continue
		}
		calls, hasCalls := m["tool_calls"].([]any)
		if !hasCalls || len(calls) == 0 {
			continue
		}
		content, exists := m["content"]
		if !exists || content == nil {
			m["content"] = " "
		} else if s, ok := content.(string); ok && s == "" {
			m["content"] = " "
		}
	}
}

// normalizeResponseModel rewrites the top-level model field to the unprefixed model ID.
func normalizeResponseModel(payload []byte, model string) []byte {
	if model == "" || len(payload) == 0 {
		return payload
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(payload, &obj) != nil || obj == nil {
		return payload
	}
	encoded, err := json.Marshal(model)
	if err != nil {
		return payload
	}
	obj["model"] = encoded
	updated, err := json.Marshal(obj)
	if err != nil {
		return payload
	}
	return updated
}

// normalizeSSELineResponseModel rewrites JSON data events while leaving comments and [DONE] intact.
func normalizeSSELineResponseModel(line []byte, model string) []byte {
	if model == "" || len(line) == 0 {
		return line
	}
	trimmed := bytes.TrimSpace(line)
	payload, ok := bytes.CutPrefix(trimmed, []byte("data:"))
	if !ok {
		return line
	}
	jsonPart := bytes.TrimSpace(payload)
	if len(jsonPart) == 0 || jsonPart[0] != '{' {
		return line
	}
	updated := normalizeResponseModel(jsonPart, model)
	if bytes.Equal(updated, jsonPart) {
		return line
	}
	var ending []byte
	if bytes.HasSuffix(line, []byte("\r\n")) {
		ending = []byte("\r\n")
	} else if bytes.HasSuffix(line, []byte("\n")) {
		ending = []byte("\n")
	}
	out := make([]byte, 0, len("data: ")+len(updated)+len(ending))
	out = append(out, "data: "...)
	out = append(out, updated...)
	out = append(out, ending...)
	return out
}
