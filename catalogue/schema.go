package catalogue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// SettingsFormSubset documents the JSON Schema 2020-12 subset that the core
// webui settings form can render. CheckSettingsSchema enforces it; core still
// validates stored config against the full schema. Keep this text in step
// with the webui renderer.
const SettingsFormSubset = `config_schema subset supported by the settings form

Root (type "object"):
  type        must be "object"
  properties  map of property name to property schema (one level only)
  required    array of names that exist in properties
  additionalProperties  boolean only
  $schema, title, description

Every property:
  type        exactly one of "string", "integer", "number", "boolean", "array"
  title, description
  default     must match the property type

  string:           format (ipv4, ipv6, hostname, uri), pattern, minLength,
                    maxLength, enum (array of strings)
  integer, number: minimum, maximum, enum (array of numbers)
  boolean:          no further keywords
  array:            items (required, a string schema), uniqueItems,
                    minItems, maxItems
    items:          type "string" plus the string keywords above, title,
                    description

Anything else ($ref, oneOf, anyOf, allOf, nested objects, arrays of
non-strings, multiple types, other keywords) is rejected. An empty or absent
schema means the client has no settings.`

var (
	rootKeywords   = set("type", "properties", "required", "additionalProperties", "$schema", "title", "description")
	commonKeywords = set("type", "title", "description", "default")
	stringKeywords = set("format", "pattern", "minLength", "maxLength", "enum")
	numberKeywords = set("minimum", "maximum", "enum")
	arrayKeywords  = set("items", "uniqueItems", "minItems", "maxItems")
	itemKeywords   = set("type", "title", "description", "format", "pattern", "minLength", "maxLength", "enum")
	stringFormats  = set("ipv4", "ipv6", "hostname", "uri")
)

func set(k ...string) map[string]bool {
	m := make(map[string]bool, len(k))
	for _, s := range k {
		m[s] = true
	}
	return m
}

// CheckSettingsSchema reports whether raw (a config_schema) lies within
// SettingsFormSubset. The error names the JSON pointer of the first offending
// keyword, e.g. "config_schema: /properties/foo/oneOf: not supported by the
// settings form". Empty, null and {} schemas pass.
func CheckSettingsSchema(raw json.RawMessage) error {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("config_schema: %w", err)
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return errors.New("config_schema: must be a JSON object")
	}
	if len(obj) == 0 {
		return nil
	}
	if err := checkRoot(obj); err != nil {
		return fmt.Errorf("config_schema: %w", err)
	}
	return nil
}

// CheckSettingsForm applies CheckSettingsSchema to the manifest's own
// config_schema. Companion schemas are not checked.
func (m *ClientManifest) CheckSettingsForm() error { return CheckSettingsSchema(m.Config) }

type ptrErr struct{ ptr, msg string }

func (e *ptrErr) Error() string { return e.ptr + ": " + e.msg }

func esc(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func sortedKeys(m map[string]any) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

func unsupported(ptr string, obj map[string]any, allowed ...map[string]bool) error {
	for _, k := range sortedKeys(obj) {
		ok := false
		for _, a := range allowed {
			if a[k] {
				ok = true
			}
		}
		if !ok {
			return &ptrErr{ptr + "/" + esc(k), "not supported by the settings form"}
		}
	}
	return nil
}

func checkRoot(obj map[string]any) error {
	if err := unsupported("", obj, rootKeywords); err != nil {
		return err
	}
	if t, ok := obj["type"]; !ok || t != "object" {
		return &ptrErr{"/type", `must be "object"`}
	}
	for _, k := range []string{"title", "description", "$schema"} {
		if v, ok := obj[k]; ok {
			if _, isStr := v.(string); !isStr {
				return &ptrErr{"/" + k, "must be a string"}
			}
		}
	}
	if v, ok := obj["additionalProperties"]; ok {
		if _, isBool := v.(bool); !isBool {
			return &ptrErr{"/additionalProperties", "must be a boolean"}
		}
	}
	props := map[string]any{}
	if v, ok := obj["properties"]; ok {
		p, isObj := v.(map[string]any)
		if !isObj {
			return &ptrErr{"/properties", "must be an object"}
		}
		props = p
	}
	for _, name := range sortedKeys(props) {
		ptr := "/properties/" + esc(name)
		ps, isObj := props[name].(map[string]any)
		if !isObj {
			return &ptrErr{ptr, "must be an object"}
		}
		if err := checkProperty(ptr, ps); err != nil {
			return err
		}
	}
	if v, ok := obj["required"]; ok {
		arr, isArr := v.([]any)
		if !isArr {
			return &ptrErr{"/required", "must be an array"}
		}
		for i, e := range arr {
			s, isStr := e.(string)
			if !isStr {
				return &ptrErr{fmt.Sprintf("/required/%d", i), "must be a string"}
			}
			if _, exists := props[s]; !exists {
				return &ptrErr{fmt.Sprintf("/required/%d", i), fmt.Sprintf("%q is not in properties", s)}
			}
		}
	}
	return nil
}

func propType(ptr string, obj map[string]any) (string, error) {
	v, ok := obj["type"]
	if !ok {
		return "", &ptrErr{ptr + "/type", "is required"}
	}
	s, isStr := v.(string)
	if !isStr {
		return "", &ptrErr{ptr + "/type", "must be a single type name"}
	}
	return s, nil
}

func checkProperty(ptr string, obj map[string]any) error {
	typ, err := propType(ptr, obj)
	if err != nil {
		return err
	}
	var specific map[string]bool
	switch typ {
	case "string":
		specific = stringKeywords
	case "integer", "number":
		specific = numberKeywords
	case "boolean":
	case "array":
		specific = arrayKeywords
	case "object":
		return &ptrErr{ptr + "/type", "nested objects are not supported by the settings form"}
	default:
		return &ptrErr{ptr + "/type", fmt.Sprintf("type %q not supported by the settings form", typ)}
	}
	if err := unsupported(ptr, obj, commonKeywords, specific); err != nil {
		return err
	}
	if err := checkAnnotations(ptr, obj); err != nil {
		return err
	}
	switch typ {
	case "string":
		if err := checkStringKeywords(ptr, obj); err != nil {
			return err
		}
	case "integer", "number":
		if err := checkNumberKeywords(ptr, obj, typ); err != nil {
			return err
		}
	case "array":
		if err := checkArrayKeywords(ptr, obj); err != nil {
			return err
		}
	}
	if d, ok := obj["default"]; ok {
		if err := checkDefault(ptr+"/default", typ, d); err != nil {
			return err
		}
	}
	return nil
}

func checkAnnotations(ptr string, obj map[string]any) error {
	for _, k := range []string{"title", "description"} {
		if v, ok := obj[k]; ok {
			if _, isStr := v.(string); !isStr {
				return &ptrErr{ptr + "/" + k, "must be a string"}
			}
		}
	}
	return nil
}

func isNumber(v any) bool { _, ok := v.(json.Number); return ok }

func isInteger(v any) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	f, err := n.Float64()
	return err == nil && !math.IsInf(f, 0) && f == math.Trunc(f)
}

func checkNonNegInt(ptr string, obj map[string]any, k string) error {
	v, ok := obj[k]
	if !ok {
		return nil
	}
	if !isInteger(v) {
		return &ptrErr{ptr + "/" + k, "must be a non-negative integer"}
	}
	if f, _ := v.(json.Number).Float64(); f < 0 {
		return &ptrErr{ptr + "/" + k, "must be a non-negative integer"}
	}
	return nil
}

func checkStringKeywords(ptr string, obj map[string]any) error {
	if v, ok := obj["format"]; ok {
		s, isStr := v.(string)
		if !isStr || !stringFormats[s] {
			return &ptrErr{ptr + "/format", "must be one of ipv4, ipv6, hostname, uri"}
		}
	}
	if v, ok := obj["pattern"]; ok {
		if _, isStr := v.(string); !isStr {
			return &ptrErr{ptr + "/pattern", "must be a string"}
		}
	}
	for _, k := range []string{"minLength", "maxLength"} {
		if err := checkNonNegInt(ptr, obj, k); err != nil {
			return err
		}
	}
	if v, ok := obj["enum"]; ok {
		arr, isArr := v.([]any)
		if !isArr {
			return &ptrErr{ptr + "/enum", "must be an array of strings"}
		}
		for i, e := range arr {
			if _, isStr := e.(string); !isStr {
				return &ptrErr{fmt.Sprintf("%s/enum/%d", ptr, i), "must be a string"}
			}
		}
	}
	return nil
}

func checkNumberKeywords(ptr string, obj map[string]any, typ string) error {
	ok := isNumber
	what := "a number"
	if typ == "integer" {
		ok, what = isInteger, "an integer"
	}
	for _, k := range []string{"minimum", "maximum"} {
		if v, has := obj[k]; has && !ok(v) {
			return &ptrErr{ptr + "/" + k, "must be " + what}
		}
	}
	if v, has := obj["enum"]; has {
		arr, isArr := v.([]any)
		if !isArr {
			return &ptrErr{ptr + "/enum", "must be an array of numbers"}
		}
		for i, e := range arr {
			if !ok(e) {
				return &ptrErr{fmt.Sprintf("%s/enum/%d", ptr, i), "must be " + what}
			}
		}
	}
	return nil
}

func checkArrayKeywords(ptr string, obj map[string]any) error {
	v, ok := obj["items"]
	if !ok {
		return &ptrErr{ptr + "/items", "is required for arrays"}
	}
	items, isObj := v.(map[string]any)
	if !isObj {
		return &ptrErr{ptr + "/items", "must be an object"}
	}
	ip := ptr + "/items"
	t, isStr := items["type"].(string)
	if !isStr || t != "string" {
		return &ptrErr{ip + "/type", `arrays of non-strings are not supported by the settings form (items type must be "string")`}
	}
	if err := unsupported(ip, items, itemKeywords); err != nil {
		return err
	}
	if err := checkAnnotations(ip, items); err != nil {
		return err
	}
	if err := checkStringKeywords(ip, items); err != nil {
		return err
	}
	if v, ok := obj["uniqueItems"]; ok {
		if _, isBool := v.(bool); !isBool {
			return &ptrErr{ptr + "/uniqueItems", "must be a boolean"}
		}
	}
	for _, k := range []string{"minItems", "maxItems"} {
		if err := checkNonNegInt(ptr, obj, k); err != nil {
			return err
		}
	}
	return nil
}

func checkDefault(ptr, typ string, v any) error {
	ok := false
	switch typ {
	case "string":
		_, ok = v.(string)
	case "integer":
		ok = isInteger(v)
	case "number":
		ok = isNumber(v)
	case "boolean":
		_, ok = v.(bool)
	case "array":
		arr, isArr := v.([]any)
		ok = isArr
		for _, e := range arr {
			if _, isStr := e.(string); !isStr {
				ok = false
			}
		}
	}
	if !ok {
		return &ptrErr{ptr, "does not match property type " + typ}
	}
	return nil
}
