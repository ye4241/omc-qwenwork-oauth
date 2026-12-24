package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const illegalRefMsg = `{"message":"[FAIL]node:oa_qwen-plus-main msg:Execution failed: illegal ref, {"}`

func mustJSONMap(t *testing.T, raw string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal test JSON: %v", err)
	}
	return m
}

func TestSaidRefNames(t *testing.T) {
	raw := `{
		"type": "object",
		"properties": {
			"properties": {
				"type": "object",
				"properties": {"$ref": {"type": "string"}, "a": {"type": "number"}},
				"required": ["$ref", "a"],
				"additionalProperties": false,
				"unevaluatedProperties": false
			},
			"list": {
				"type": "array",
				"items": {
					"anyOf": [
						{
							"type": "object",
							"description": "A ref.",
							"properties": {"$ref": {"type": "string"}},
							"required": ["$ref"]
						},
						{"type": "null"}
					]
				}
			},
			"any": {
				"type": "object",
				"additionalProperties": {
					"type": "object",
					"properties": {"$ref": {"type": "string"}}
				},
				"default": {
					"properties": {"$ref": {"type": "string"}}
				}
			}
		}
	}`
	orig := mustJSONMap(t, raw)
	before := cloneJSONValue(orig)

	got := saidRefNames(orig)
	want := mustJSONMap(t, `{
		"type": "object",
		"properties": {
			"properties": {
				"type": "object",
				"properties": {"a": {"type": "number"}},
				"required": ["a"],
				"description": "Must have the key \"$ref\": {\"type\":\"string\"}"
			},
			"list": {
				"type": "array",
				"items": {
					"anyOf": [
						{
							"type": "object",
							"description": "A ref. Must have the key \"$ref\": {\"type\":\"string\"}",
							"properties": {}
						},
						{"type": "null"}
					]
				}
			},
			"any": {
				"type": "object",
				"additionalProperties": {
					"type": "object",
					"properties": {},
					"description": "May have the key \"$ref\": {\"type\":\"string\"}"
				},
				"default": {
					"properties": {"$ref": {"type": "string"}}
				}
			}
		}
	}`)
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("saidRefNames mismatch:\ngot:\n%s\nwant:\n%s", gotJSON, wantJSON)
	}
	if !reflect.DeepEqual(orig, before) {
		t.Fatalf("saidRefNames mutated its input")
	}

	pointerOnly := mustJSONMap(t, `{"type":"object","properties":{"item":{"$ref":"#/$defs/Item"}},"$defs":{"Item":{"type":"object"}}}`)
	if !reflect.DeepEqual(saidRefNames(pointerOnly), pointerOnly) {
		t.Fatalf("saidRefNames changed schema with no property named $ref")
	}
	if saidRefNames(nil) != nil {
		t.Fatalf("saidRefNames(nil) must return nil")
	}
}

func TestResolvedRefs(t *testing.T) {
	item := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"name": map[string]any{"type": "string"},
		},
		"required": []any{"name"},
	}
	orig := mustJSONMap(t, `{
		"type": "object",
		"properties": {
			"list": {"type": "array", "items": {"$ref": "#/definitions/Item"}},
			"either": {"anyOf": [{"$ref": "#/$defs/a~1b~0c"}, {"type": "null"}]},
			"worded": {"$ref": "#/$defs/Item", "description": "This one."},
			"chained": {"$ref": "#/$defs/Chain"},
			"gone": {"$ref": "#/$defs/Nope"},
			"outside": {"$ref": "https://example.com/s.json"},
			"$ref": {"type": "string", "description": "a parameter named $ref"}
		},
		"$defs": {
			"Item": {"type": "object", "description": "An item.", "properties": {"name": {"type": "string"}}, "required": ["name"]},
			"a/b~c": {"type": "number"},
			"Chain": {"$ref": "#/$defs/Item"}
		},
		"definitions": {
			"Item": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}
		}
	}`)
	before := cloneJSONValue(orig)
	got := resolvedRefs(orig)
	want := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"list":   map[string]any{"type": "array", "items": item},
			"either": map[string]any{"anyOf": []any{map[string]any{"type": "number"}, map[string]any{"type": "null"}}},
			"worded": map[string]any{
				"type":        "object",
				"description": "This one.",
				"properties":  map[string]any{"name": map[string]any{"type": "string"}},
				"required":    []any{"name"},
			},
			"chained": map[string]any{
				"type":        "object",
				"description": "An item.",
				"properties":  map[string]any{"name": map[string]any{"type": "string"}},
				"required":    []any{"name"},
			},
			"gone":    map[string]any{},
			"outside": map[string]any{},
			"$ref":    map[string]any{"type": "string", "description": "a parameter named $ref"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		gotJSON, _ := json.MarshalIndent(got, "", "  ")
		wantJSON, _ := json.MarshalIndent(want, "", "  ")
		t.Fatalf("resolvedRefs mismatch:\ngot:\n%s\nwant:\n%s", gotJSON, wantJSON)
	}
	if !reflect.DeepEqual(orig, before) {
		t.Fatalf("resolvedRefs mutated its input")
	}

	// Cyclic node reference terminates with {}.
	tree := mustJSONMap(t, `{
		"type": "object",
		"properties": {"root": {"$ref": "#/$defs/Node"}},
		"$defs": {
			"Node": {
				"type": "object",
				"properties": {
					"v": {"type": "string"},
					"kids": {"type": "array", "items": {"$ref": "#/$defs/Node"}}
				}
			}
		}
	}`)
	wantTree := mustJSONMap(t, `{
		"type": "object",
		"properties": {
			"root": {
				"type": "object",
				"properties": {
					"v": {"type": "string"},
					"kids": {"type": "array", "items": {}}
				}
			}
		}
	}`)
	if gotTree := resolvedRefs(tree); !reflect.DeepEqual(gotTree, wantTree) {
		t.Fatalf("cyclic tree mismatch: %#v", gotTree)
	}

	// Root self-reference strips $defs and terminates with {}.
	rootSelf := mustJSONMap(t, `{"type":"object","properties":{"self":{"$ref":"#"}},"$defs":{"Item":{"type":"string"}}}`)
	wantSelf := mustJSONMap(t, `{"type":"object","properties":{"self":{"type":"object","properties":{"self":{}}}}}`)
	if gotSelf := resolvedRefs(rootSelf); !reflect.DeepEqual(gotSelf, wantSelf) {
		t.Fatalf("root self-ref mismatch: %#v", gotSelf)
	}

	// Array index segment inside JSON Pointer.
	arrRef := mustJSONMap(t, `{"type":"object","properties":{"first":{"$ref":"#/$defs/list/0"}},"$defs":{"list":[{"type":"integer"}]}}`)
	wantArr := mustJSONMap(t, `{"type":"object","properties":{"first":{"type":"integer"}}}`)
	if gotArr := resolvedRefs(arrRef); !reflect.DeepEqual(gotArr, wantArr) {
		t.Fatalf("array JSON Pointer mismatch: %#v", gotArr)
	}

	// Exponential blowup (10^12) is bounded by maxRefNodes.
	defs := map[string]any{"d12": map[string]any{"type": "string"}}
	for i := 0; i < 12; i++ {
		props := make(map[string]any, 10)
		for j := 0; j < 10; j++ {
			props["p"+strconv.Itoa(j)] = map[string]any{"$ref": "#/$defs/d" + strconv.Itoa(i+1)}
		}
		defs["d"+strconv.Itoa(i)] = map[string]any{"type": "object", "properties": props}
	}
	blowup := map[string]any{
		"type":       "object",
		"properties": map[string]any{"a": map[string]any{"$ref": "#/$defs/d0"}},
		"$defs":      defs,
	}
	encoded, err := json.Marshal(resolvedRefs(blowup))
	if err != nil {
		t.Fatalf("marshal bounded schema: %v", err)
	}
	if strings.Contains(string(encoded), `"$ref":`) {
		t.Fatalf("bounded schema still contains $ref pointer")
	}
	if len(encoded) >= 2_000_000 {
		t.Fatalf("bounded schema too large: %d bytes", len(encoded))
	}
}

func TestExecutorToolRefMending(t *testing.T) {
	signozRaw := `{
		"type": "object",
		"properties": {
			"panels": {
				"type": "array",
				"items": {
					"type": "object",
					"properties": {
						"content": {"$ref": "#/$defs/CommonJSONRef"}
					}
				}
			}
		},
		"$defs": {
			"CommonJSONRef": {
				"type": "object",
				"description": "A reference.",
				"properties": {"$ref": {"type": "string"}},
				"additionalProperties": false
			}
		}
	}`
	bareRaw := `{"type":"object","properties":{"$ref":{"type":"string"}},"required":["$ref"]}`
	pointerRaw := `{"type":"object","properties":{"item":{"$ref":"#/$defs/Item"}},"$defs":{"Item":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}}`
	cleanRaw := `{"type":"object","properties":{"a":{"type":"string"}}}`

	type sentCall struct {
		model string
		tools []any
	}

	makePayload := func(model, schemaJSON string) []byte {
		return []byte(`{"model":"` + model + `","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"t","description":"T.","parameters":` + schemaJSON + `}}]}`)
	}

	newHarness := func(t *testing.T, provider string, refuses func(model string, tools []any) bool) (*Service, *[]sentCall, *int) {
		t.Helper()
		var mu sync.Mutex
		var sent []sentCall
		streamClosed := 0
		errStreams := map[string]string{}
		okStreams := map[string]int{}
		nextID := 0
		maasBase := "https://maas.qwenwork.cn"
		if provider == providerIntlID {
			maasBase = "https://maas.qwenwork.ai"
		}
		s := newTestService(t, func(method string, payload any) (json.RawMessage, error) {
			switch method {
			case pluginabi.MethodHostHTTPDo:
				b, _ := json.Marshal(payload)
				var wrap struct {
					Request pluginapi.HTTPRequest `json:"request"`
				}
				_ = json.Unmarshal(b, &wrap)
				if strings.HasSuffix(wrap.Request.URL, "/api/desktop-sessions") {
					return json.Marshal(pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Body:       []byte(`{"access_token":"sk-ref-test","base_url":"` + maasBase + `","ttl_ms":7200000}`),
					})
				}
				if strings.HasSuffix(wrap.Request.URL, "/v1/chat/completions") {
					var reqBody struct {
						Model string `json:"model"`
						Tools []any  `json:"tools"`
					}
					_ = json.Unmarshal(wrap.Request.Body, &reqBody)
					mu.Lock()
					sent = append(sent, sentCall{model: reqBody.Model, tools: reqBody.Tools})
					mu.Unlock()
					if refuses(reqBody.Model, reqBody.Tools) {
						return json.Marshal(pluginapi.HTTPResponse{
							StatusCode: http.StatusBadRequest,
							Body:       []byte(illegalRefMsg),
						})
					}
					return json.Marshal(pluginapi.HTTPResponse{
						StatusCode: http.StatusOK,
						Headers:    http.Header{"Content-Type": {"application/json"}},
						Body:       []byte(`{"id":"chatcmpl-ok","model":"` + reqBody.Model + `","choices":[]}`),
					})
				}
				t.Fatalf("unexpected URL: %s", wrap.Request.URL)
				return nil, nil

			case pluginabi.MethodHostHTTPDoStream:
				b, _ := json.Marshal(payload)
				var req struct {
					Body []byte `json:"body"`
				}
				_ = json.Unmarshal(b, &req)
				var reqBody struct {
					Model string `json:"model"`
					Tools []any  `json:"tools"`
				}
				_ = json.Unmarshal(req.Body, &reqBody)
				mu.Lock()
				nextID++
				id := "up-" + strconv.Itoa(nextID)
				sent = append(sent, sentCall{model: reqBody.Model, tools: reqBody.Tools})
				rejected := refuses(reqBody.Model, reqBody.Tools)
				if rejected {
					errStreams[id] = illegalRefMsg
				} else {
					okStreams[id] = 0
				}
				mu.Unlock()
				if rejected {
					return json.Marshal(upstreamStream{Status: http.StatusBadRequest, ID: id})
				}
				return json.Marshal(upstreamStream{
					Status:  http.StatusOK,
					Headers: http.Header{"Content-Type": {"text/event-stream"}},
					ID:      id,
				})

			case pluginabi.MethodHostHTTPStreamRead:
				b, _ := json.Marshal(payload)
				var req struct {
					StreamID string `json:"stream_id"`
				}
				_ = json.Unmarshal(b, &req)
				mu.Lock()
				defer mu.Unlock()
				if msg, ok := errStreams[req.StreamID]; ok {
					delete(errStreams, req.StreamID)
					return json.Marshal(streamChunk{Payload: []byte(msg), Done: true})
				}
				if _, ok := okStreams[req.StreamID]; ok {
					delete(okStreams, req.StreamID)
					return json.Marshal(streamChunk{Payload: []byte("data: [DONE]\n\n"), Done: true})
				}
				return json.Marshal(streamChunk{Done: true})

			case pluginabi.MethodHostHTTPStreamClose:
				mu.Lock()
				streamClosed++
				mu.Unlock()
				return json.Marshal(map[string]any{})

			case pluginabi.MethodHostStreamEmit, pluginabi.MethodHostStreamClose:
				return json.Marshal(map[string]any{})

			default:
				t.Fatalf("unexpected RPC method: %s", method)
				return nil, nil
			}
		})
		return s, &sent, &streamClosed
	}

	callExec := func(t *testing.T, s *Service, stream bool, provider, model, schemaJSON string) error {
		t.Helper()
		storage := []byte(`{"type":"` + provider + `","token":"tok_ref"}`)
		req := executorRPCRequest{
			ExecutorRequest: pluginapi.ExecutorRequest{
				AuthProvider: provider,
				Model:        model,
				Format:       "openai",
				Payload:      makePayload(model, schemaJSON),
				StorageJSON:  storage,
			},
			Callback: "cb-ref",
			StreamID: "down-ref",
		}
		if !stream {
			_, err := s.execute(req)
			return err
		}
		_, err := s.executeStream(req)
		s.wg.Wait()
		return err
	}

	// 1. Property named $ref refused across both providers and execute/executeStream.
	for _, provider := range []string{providerID, providerIntlID} {
		for _, stream := range []bool{false, true} {
			mode := "sync"
			if stream {
				mode = "stream"
			}
			t.Run(provider+"/"+mode+"/named_ref", func(t *testing.T) {
				s, sent, _ := newHarness(t, provider, func(model string, tools []any) bool {
					return model == "oa_qwen-plus-main" && toolsHaveRefNamed(tools)
				})
				if err := callExec(t, s, stream, provider, "oa_qwen-plus-main", bareRaw); err != nil {
					t.Fatalf("bare schema failed: %v", err)
				}
				if len(*sent) != 2 {
					t.Fatalf("expected 2 calls (initial + retry), got %d", len(*sent))
				}
				if toolsHaveRefNamed((*sent)[1].tools) {
					t.Fatalf("retry still had property named $ref")
				}

				// Subsequent request with SigNoz schema starts mended and preserves $ref pointer.
				if err := callExec(t, s, stream, provider, "oa_qwen-plus-main", signozRaw); err != nil {
					t.Fatalf("signoz schema failed: %v", err)
				}
				if len(*sent) != 3 {
					t.Fatalf("expected 3 total calls (remembered), got %d", len(*sent))
				}
				if toolsHaveRefNamed((*sent)[2].tools) || !toolsHaveRefPointer((*sent)[2].tools) {
					t.Fatalf("expected $ref name removed and $ref pointer preserved")
				}

				// Other models receive untouched schemas.
				if err := callExec(t, s, stream, provider, "flash", signozRaw); err != nil {
					t.Fatalf("other model failed: %v", err)
				}
				if !toolsHaveRefNamed((*sent)[3].tools) {
					t.Fatalf("other model schema should remain untouched")
				}
			})

			t.Run(provider+"/"+mode+"/pointer_ref", func(t *testing.T) {
				s, sent, _ := newHarness(t, provider, func(model string, tools []any) bool {
					return model == "oa_qwen-plus-main" && toolsHaveRefPointer(tools)
				})
				if err := callExec(t, s, stream, provider, "oa_qwen-plus-main", pointerRaw); err != nil {
					t.Fatalf("pointer schema failed: %v", err)
				}
				if len(*sent) != 2 {
					t.Fatalf("expected 2 calls, got %d", len(*sent))
				}
				if toolsHaveRefPointer((*sent)[1].tools) {
					t.Fatalf("retry still had $ref pointer")
				}
				// Remembered for next call.
				if err := callExec(t, s, stream, provider, "oa_qwen-plus-main", pointerRaw); err != nil {
					t.Fatalf("second pointer schema failed: %v", err)
				}
				if len(*sent) != 3 {
					t.Fatalf("expected 3 total calls, got %d", len(*sent))
				}
				// Other model stays untouched.
				if err := callExec(t, s, stream, provider, "flash", pointerRaw); err != nil {
					t.Fatalf("other model failed: %v", err)
				}
				if !toolsHaveRefPointer((*sent)[3].tools) {
					t.Fatalf("other model schema should remain untouched")
				}
			})
		}
	}

	// 2. Model refusing both property named $ref and pointers retries once for each.
	t.Run("both_named_and_pointer", func(t *testing.T) {
		s, sent, _ := newHarness(t, providerID, func(model string, tools []any) bool {
			return model == "oa_qwen-plus-main" && (toolsHaveRefNamed(tools) || toolsHaveRefPointer(tools))
		})
		if err := callExec(t, s, false, providerID, "oa_qwen-plus-main", signozRaw); err != nil {
			t.Fatalf("expected success after both mends, got %v", err)
		}
		if len(*sent) != 3 {
			t.Fatalf("expected 3 calls (initial + name mend + pointer mend), got %d", len(*sent))
		}
		if toolsHaveRefNamed((*sent)[2].tools) || toolsHaveRefPointer((*sent)[2].tools) {
			t.Fatalf("final retry should have neither $ref name nor pointer")
		}
		if err := callExec(t, s, false, providerID, "oa_qwen-plus-main", signozRaw); err != nil {
			t.Fatalf("expected remembered success on 1 call, got %v", err)
		}
		if len(*sent) != 4 {
			t.Fatalf("expected 4 total calls, got %d", len(*sent))
		}

		// Shutdown clears remembered models.
		s.Shutdown()
		if len(s.refNames) != 0 || len(s.refLess) != 0 {
			t.Fatalf("Shutdown did not clear refNames/refLess")
		}
	})

	// 3. Stubborn model stops without leaking upstream error bodies.
	t.Run("stubborn_and_sanitized", func(t *testing.T) {
		for _, stream := range []bool{false, true} {
			s, sent, closed := newHarness(t, providerID, func(_ string, _ []any) bool { return true })
			err := callExec(t, s, stream, providerID, "oa_qwen-plus-main", cleanRaw)
			if err == nil {
				t.Fatalf("expected error from stubborn model")
			}
			if strings.Contains(strings.ToLower(err.Error()), "illegal ref") {
				t.Fatalf("upstream error body leaked: %v", err)
			}
			if len(*sent) != 1 {
				t.Fatalf("expected 1 attempt with no $ref, got %d", len(*sent))
			}
			if len(s.refNames) != 0 || len(s.refLess) != 0 {
				t.Fatalf("nothing should be remembered when nothing was mended")
			}
			if stream && *closed != 1 {
				t.Fatalf("expected upstream stream handle closed, got %d", *closed)
			}

			// With both a named $ref and a pointer, stops after initial + 2 mends.
			err = callExec(t, s, stream, providerID, "oa_qwen-plus-main", signozRaw)
			if err == nil {
				t.Fatalf("expected error from stubborn signoz model")
			}
			if strings.Contains(strings.ToLower(err.Error()), "illegal ref") {
				t.Fatalf("upstream error body leaked on retry: %v", err)
			}
			if len(*sent) != 4 {
				t.Fatalf("expected 1 + 3 calls total, got %d", len(*sent))
			}
			if stream && *closed != 4 {
				t.Fatalf("expected all 4 upstream stream handles closed, got %d", *closed)
			}
		}
	})
}
