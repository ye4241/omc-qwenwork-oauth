package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	maxSchemaDepth    = 64
	maxRefNodes       = 20000
	maxRefScanDepth   = 128
	maxStreamErrBytes = 64 << 10
)

var (
	illegalRefPattern = regexp.MustCompile(`(?i)\billegal ref\b`)
	schemaSubOne      = []string{"items", "additionalItems", "unevaluatedItems", "contains", "not", "if", "then", "else", "propertyNames", "additionalProperties", "unevaluatedProperties"}
	schemaSubList     = []string{"anyOf", "oneOf", "allOf", "prefixItems"}
	schemaSubMap      = []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
)

// eachSchema visits every nested schema position in node without descending
// into non-schema data such as default values or property names.
func eachSchema(node any, visit func(map[string]any), depth int) {
	if depth > maxSchemaDepth {
		return
	}
	m, ok := node.(map[string]any)
	if !ok || m == nil {
		return
	}
	visit(m)
	for _, k := range schemaSubOne {
		eachSchema(m[k], visit, depth+1)
	}
	for _, k := range schemaSubList {
		if list, ok := m[k].([]any); ok {
			for _, item := range list {
				eachSchema(item, visit, depth+1)
			}
		}
	}
	for _, k := range schemaSubMap {
		if sub, ok := m[k].(map[string]any); ok {
			for _, v := range sub {
				eachSchema(v, visit, depth+1)
			}
		}
	}
}

func cloneJSONValue(v any) any {
	switch cur := v.(type) {
	case map[string]any:
		if cur == nil {
			return nil
		}
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			out[k] = cloneJSONValue(val)
		}
		return out
	case []any:
		if cur == nil {
			return nil
		}
		out := make([]any, len(cur))
		for i, val := range cur {
			out[i] = cloneJSONValue(val)
		}
		return out
	default:
		return v
	}
}

func marshalCompactJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return "{}"
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func refNamed(s map[string]any) bool {
	props, ok := s["properties"].(map[string]any)
	if !ok || props == nil {
		return false
	}
	_, exists := props["$ref"]
	return exists
}

// saidRefNames moves any property literally named "$ref" into its object's
// description and relaxes additionalProperties/unevaluatedProperties: false so
// models that mistake the property name for a JSON Pointer still accept the schema.
func saidRefNames(schema any) any {
	orig, ok := schema.(map[string]any)
	if !ok || orig == nil {
		return schema
	}
	root := cloneJSONValue(orig).(map[string]any)
	eachSchema(root, func(s map[string]any) {
		if !refNamed(s) {
			return
		}
		props := s["properties"].(map[string]any)
		named := props["$ref"]
		delete(props, "$ref")

		must := false
		if reqList, ok := s["required"].([]any); ok {
			filtered := make([]any, 0, len(reqList))
			for _, item := range reqList {
				if name, ok := item.(string); ok && name == "$ref" {
					must = true
					continue
				}
				filtered = append(filtered, item)
			}
			if must {
				if len(filtered) == 0 {
					delete(s, "required")
				} else {
					s["required"] = filtered
				}
			}
		}

		for _, k := range []string{"additionalProperties", "unevaluatedProperties"} {
			if b, ok := s[k].(bool); ok && !b {
				delete(s, k)
			}
		}

		qualifier := "May"
		if must {
			qualifier = "Must"
		}
		note := qualifier + ` have the key "$ref": ` + marshalCompactJSON(named)
		if desc, ok := s["description"].(string); ok && desc != "" {
			s["description"] = desc + " " + note
		} else {
			s["description"] = note
		}
	}, 0)
	return root
}

// resolvedRefs inlines internal JSON Pointer $ref values for models that refuse
// them. Cyclic, missing, external, and over-budget pointers are dropped.
func resolvedRefs(schema any) any {
	root, ok := schema.(map[string]any)
	if !ok || root == nil {
		return schema
	}
	rest := make(map[string]any, len(root))
	for k, v := range root {
		if k == "$defs" || k == "definitions" {
			continue
		}
		rest[k] = v
	}

	target := func(ref string) map[string]any {
		if ref == "#" {
			return rest
		}
		if !strings.HasPrefix(ref, "#/") {
			return nil
		}
		var at any = root
		for _, seg := range strings.Split(ref[2:], "/") {
			seg = strings.ReplaceAll(seg, "~1", "/")
			seg = strings.ReplaceAll(seg, "~0", "~")
			switch cur := at.(type) {
			case map[string]any:
				next, exists := cur[seg]
				if !exists {
					return nil
				}
				at = next
			case []any:
				idx, err := strconv.Atoi(seg)
				if err != nil || idx < 0 || idx >= len(cur) {
					return nil
				}
				at = cur[idx]
			default:
				return nil
			}
		}
		m, _ := at.(map[string]any)
		return m
	}

	left := maxRefNodes
	var walk func(node any, chain []string) any
	walk = func(node any, chain []string) any {
		switch cur := node.(type) {
		case []any:
			out := make([]any, len(cur))
			for i, v := range cur {
				out[i] = walk(v, chain)
			}
			return out
		case map[string]any:
			if cur == nil {
				return nil
			}
			if len(chain) > 0 {
				left--
			}
			ref, hasRef := cur["$ref"].(string)
			out := make(map[string]any, len(cur))
			for k, v := range cur {
				if k == "$ref" && hasRef {
					continue
				}
				out[k] = walk(v, chain)
			}
			if !hasRef || slices.Contains(chain, ref) || left <= 0 {
				return out
			}
			at := target(ref)
			if at == nil {
				return out
			}
			nextChain := make([]string, len(chain)+1)
			copy(nextChain, chain)
			nextChain[len(chain)] = ref
			resolved, ok := walk(at, nextChain).(map[string]any)
			if !ok || resolved == nil {
				return out
			}
			merged := make(map[string]any, len(resolved)+len(out))
			for k, v := range resolved {
				merged[k] = v
			}
			for k, v := range out {
				merged[k] = v
			}
			return merged
		default:
			return node
		}
	}

	return walk(rest, nil)
}

func forEachToolParameters(tools []any, fn func(toolFn map[string]any, params map[string]any)) {
	for _, item := range tools {
		tool, ok := item.(map[string]any)
		if !ok {
			continue
		}
		toolFn, ok := tool["function"].(map[string]any)
		if !ok {
			continue
		}
		params, ok := toolFn["parameters"].(map[string]any)
		if !ok || params == nil {
			continue
		}
		fn(toolFn, params)
	}
}

func hasRefPointer(node any, depth int) bool {
	if depth > maxRefScanDepth {
		return false
	}
	switch cur := node.(type) {
	case []any:
		for _, v := range cur {
			if hasRefPointer(v, depth+1) {
				return true
			}
		}
	case map[string]any:
		if _, ok := cur["$ref"].(string); ok {
			return true
		}
		for _, v := range cur {
			if hasRefPointer(v, depth+1) {
				return true
			}
		}
	}
	return false
}

func toolsHaveRefNamed(tools []any) bool {
	found := false
	forEachToolParameters(tools, func(_ map[string]any, params map[string]any) {
		if found {
			return
		}
		eachSchema(params, func(s map[string]any) {
			if !found && refNamed(s) {
				found = true
			}
		}, 0)
	})
	return found
}

func toolsHaveRefPointer(tools []any) bool {
	found := false
	forEachToolParameters(tools, func(_ map[string]any, params map[string]any) {
		if !found && hasRefPointer(params, 0) {
			found = true
		}
	})
	return found
}

func toolsMayHaveRef(body map[string]any) bool {
	tools, ok := body["tools"].([]any)
	if !ok || len(tools) == 0 {
		return false
	}
	return toolsHaveRefNamed(tools) || toolsHaveRefPointer(tools)
}

func isIllegalRefError(body []byte) bool {
	return illegalRefPattern.Match(body)
}

func refModelKey(provider, model string) string {
	return provider + "\x00" + model
}

func (s *Service) applyKnownToolRefFixes(body map[string]any, key string) {
	tools, ok := body["tools"].([]any)
	if !ok || len(tools) == 0 || key == "" {
		return
	}
	s.mu.Lock()
	fixNames := s.refNames[key]
	fixRefs := s.refLess[key]
	s.mu.Unlock()
	if !fixNames && !fixRefs {
		return
	}
	forEachToolParameters(tools, func(toolFn map[string]any, params map[string]any) {
		var updated any = params
		if fixNames {
			updated = saidRefNames(updated)
		}
		if fixRefs {
			updated = resolvedRefs(updated)
		}
		toolFn["parameters"] = updated
	})
}

func (s *Service) mendToolRefs(errBody []byte, body map[string]any, key string) bool {
	if !isIllegalRefError(errBody) {
		return false
	}
	tools, ok := body["tools"].([]any)
	if !ok || len(tools) == 0 {
		return false
	}
	named := toolsHaveRefNamed(tools)
	if !named && !toolsHaveRefPointer(tools) {
		return false
	}
	if key != "" {
		s.mu.Lock()
		if named {
			s.refNames[key] = true
		} else {
			s.refLess[key] = true
		}
		s.mu.Unlock()
	}
	forEachToolParameters(tools, func(toolFn map[string]any, params map[string]any) {
		if named {
			toolFn["parameters"] = saidRefNames(params)
		} else {
			toolFn["parameters"] = resolvedRefs(params)
		}
	})
	return true
}
