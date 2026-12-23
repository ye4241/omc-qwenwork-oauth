package main

import (
	_ "embed"
	"encoding/base64"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	pluginID         = "omc-qwenwork-oauth"
	pluginName       = "OMC QwenWork OAuth"
	providerID       = "qwenwork"
	providerName     = "QwenWork"
	providerIntlID   = "qwenwork-intl"
	providerIntlName = "QwenWork Intl"
	resourcePrefix   = "/v0/resource/plugins/" + pluginID
)

//go:embed assets/logo.png
var pluginLogoPNG []byte

//go:embed assets/qwenwork.svg
var qwenworkLogoSVG []byte

//go:embed assets/omc.json
var omcDescriptorJSON []byte

var (
	pluginLogo   = "data:image/png;base64," + base64.StdEncoding.EncodeToString(pluginLogoPNG)
	providerLogo = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(qwenworkLogoSVG)
)

func managementRoutes() map[string]any {
	return map[string]any{
		"resources": []map[string]any{
			{"path": "/logo.png", "menu": "", "description": "Plugin sticker mark."},
			{"path": "/qwenwork.svg", "menu": "", "description": "QwenWork provider mark."},
			{"path": "/omc.json", "menu": "", "description": "Public OMC plugin declaration."},
		},
	}
}

// handleManagementResource serves only embedded public assets without touching credentials or the network.
func handleManagementResource(r pluginapi.ManagementRequest) (pluginapi.ManagementResponse, error) {
	var body []byte
	var contentType, cache string
	switch r.Path {
	case resourcePrefix + "/logo.png":
		body, contentType, cache = pluginLogoPNG, "image/png", "public, max-age=86400"
	case resourcePrefix + "/qwenwork.svg":
		body, contentType, cache = qwenworkLogoSVG, "image/svg+xml", "public, max-age=86400"
	case resourcePrefix + "/omc.json":
		body, contentType, cache = omcDescriptorJSON, "application/json; charset=utf-8", "no-cache"
	default:
		return pluginapi.ManagementResponse{StatusCode: http.StatusNotFound, Body: []byte("not found")}, nil
	}
	if r.Method != http.MethodGet {
		return pluginapi.ManagementResponse{
			StatusCode: http.StatusMethodNotAllowed,
			Headers:    http.Header{"Allow": {http.MethodGet}},
			Body:       []byte("method not allowed"),
		}, nil
	}
	return pluginapi.ManagementResponse{
		StatusCode: http.StatusOK,
		Headers: http.Header{
			"Content-Type":            {contentType},
			"Cache-Control":           {cache},
			"X-Content-Type-Options":  {"nosniff"},
			"Content-Security-Policy": {"default-src 'none'; style-src 'unsafe-inline'"},
		},
		Body: append([]byte(nil), body...),
	}, nil
}
