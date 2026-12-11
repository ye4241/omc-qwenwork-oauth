package main

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

func (s *Service) doHTTP(callbackID, method, target string, headers http.Header, body []byte) (pluginapi.HTTPResponse, error) {
	var out pluginapi.HTTPResponse
	if s.RPC == nil {
		return out, fault("transport_error", "qwenwork: host HTTP callback unavailable", http.StatusServiceUnavailable)
	}
	req := pluginapi.HTTPRequest{
		Method:  method,
		URL:     target,
		Headers: headers,
		Body:    body,
	}
	raw, err := s.RPC(pluginabi.MethodHostHTTPDo, map[string]any{
		"host_callback_id": callbackID,
		"request":          req,
	})
	if err != nil {
		return out, classifyTransportError(err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fault("upstream_error", "qwenwork: invalid host HTTP response", http.StatusBadGateway)
	}
	return out, nil
}

func (s *Service) emitStreamChunk(streamID string, payload []byte) error {
	if s.RPC == nil {
		return fault("transport_error", "qwenwork: host stream callback unavailable", http.StatusServiceUnavailable)
	}
	_, err := s.RPC(pluginabi.MethodHostStreamEmit, map[string]any{
		"stream_id": streamID,
		"payload":   payload,
	})
	return err
}

func (s *Service) closeStream(streamID string, streamErr error) error {
	if s.RPC == nil {
		return nil
	}
	req := map[string]any{"stream_id": streamID}
	if streamErr != nil {
		req["error"] = streamErr.Error()
	}
	_, err := s.RPC(pluginabi.MethodHostStreamClose, req)
	return err
}

func classifyTransportError(err error) *pluginabi.Error {
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "context canceled"),
		strings.Contains(text, "client closed"),
		strings.Contains(text, "client disconnected"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "connection reset"):
		return fault("client_closed", "qwenwork: caller closed request before upstream answered", 499)
	case strings.Contains(text, "deadline exceeded"),
		strings.Contains(text, "timeout"),
		strings.Contains(text, "timed out"):
		return &pluginabi.Error{
			Code:       "upstream_timeout",
			Message:    "qwenwork: upstream request timed out",
			HTTPStatus: http.StatusGatewayTimeout,
			Retryable:  true,
		}
	default:
		return &pluginabi.Error{
			Code:       "transport_error",
			Message:    "qwenwork: upstream transport failed",
			HTTPStatus: http.StatusServiceUnavailable,
			Retryable:  true,
		}
	}
}
