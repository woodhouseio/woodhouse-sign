package catalogue

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func obj(props string) string {
	return `{"type":"object","properties":` + props + `}`
}

func TestSettingsSchemaAccepted(t *testing.T) {
	cases := map[string]string{
		"empty":        ``,
		"null":         `null`,
		"empty object": `{}`,
		"bare root":    `{"type":"object"}`,
		"root keywords": `{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","title":"t","description":"d",
			"additionalProperties":false,"required":["a"],"properties":{"a":{"type":"string"}}}`,
		"additionalProperties true": `{"type":"object","additionalProperties":true}`,
		"string all":                obj(`{"a":{"type":"string","title":"t","description":"d","default":"x","format":"hostname","pattern":"^a","minLength":1,"maxLength":5,"enum":["x","y"]}}`),
		"format ipv4":               obj(`{"a":{"type":"string","format":"ipv4"}}`),
		"format ipv6":               obj(`{"a":{"type":"string","format":"ipv6"}}`),
		"format uri":                obj(`{"a":{"type":"string","format":"uri"}}`),
		"integer all":               obj(`{"a":{"type":"integer","minimum":1,"maximum":10,"enum":[1,2],"default":3}}`),
		"number all":                obj(`{"a":{"type":"number","minimum":0.5,"maximum":1.5,"enum":[0.5,1],"default":1.25}}`),
		"boolean":                   obj(`{"a":{"type":"boolean","default":false}}`),
		"array all":                 obj(`{"a":{"type":"array","items":{"type":"string","title":"t","description":"d","format":"uri","pattern":"x","minLength":1,"maxLength":9,"enum":["u"]},"uniqueItems":true,"minItems":0,"maxItems":4,"default":["a"]}}`),
		"integer as 1.0":            obj(`{"a":{"type":"integer","default":2.0}}`),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			if err := CheckSettingsSchema(json.RawMessage(s)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSettingsSchemaRejected(t *testing.T) {
	cases := []struct{ name, schema, want string }{
		{"root keyword", `{"type":"object","oneOf":[]}`, "config_schema: /oneOf: not supported by the settings form"},
		{"root $ref", `{"type":"object","$ref":"#/x"}`, "config_schema: /$ref: not supported by the settings form"},
		{"root not object type", `{"type":"array"}`, "/type"},
		{"root no type", `{"properties":{}}`, "/type"},
		{"root non-object", `[]`, "must be a JSON object"},
		{"additionalProperties schema", `{"type":"object","additionalProperties":{"type":"string"}}`, "/additionalProperties"},
		{"required unknown", `{"type":"object","properties":{"a":{"type":"string"}},"required":["b"]}`, "/required/0"},
		{"required non-array", `{"type":"object","required":"a"}`, "/required"},
		{"prop oneOf", obj(`{"foo":{"type":"string","oneOf":[]}}`), "config_schema: /properties/foo/oneOf: not supported by the settings form"},
		{"prop $ref", obj(`{"foo":{"$ref":"#/x"}}`), "/properties/foo/type"},
		{"prop anyOf", obj(`{"foo":{"type":"string","anyOf":[]}}`), "/properties/foo/anyOf"},
		{"prop allOf", obj(`{"foo":{"type":"string","allOf":[]}}`), "/properties/foo/allOf"},
		{"nested object", obj(`{"foo":{"type":"object","properties":{}}}`), "/properties/foo/type"},
		{"multiple types", obj(`{"foo":{"type":["string","null"]}}`), "/properties/foo/type"},
		{"unknown type", obj(`{"foo":{"type":"null"}}`), "/properties/foo/type"},
		{"string with minimum", obj(`{"foo":{"type":"string","minimum":1}}`), "/properties/foo/minimum"},
		{"integer with pattern", obj(`{"foo":{"type":"integer","pattern":"x"}}`), "/properties/foo/pattern"},
		{"boolean with enum", obj(`{"foo":{"type":"boolean","enum":[true]}}`), "/properties/foo/enum"},
		{"bad format", obj(`{"foo":{"type":"string","format":"email"}}`), "/properties/foo/format"},
		{"string enum non-string", obj(`{"foo":{"type":"string","enum":["a",1]}}`), "/properties/foo/enum/1"},
		{"integer minimum fractional", obj(`{"foo":{"type":"integer","minimum":1.5}}`), "/properties/foo/minimum"},
		{"negative minLength", obj(`{"foo":{"type":"string","minLength":-1}}`), "/properties/foo/minLength"},
		{"array of integers", obj(`{"foo":{"type":"array","items":{"type":"integer"}}}`), "/properties/foo/items/type"},
		{"array of objects", obj(`{"foo":{"type":"array","items":{"type":"object"}}}`), "/properties/foo/items/type"},
		{"array no items", obj(`{"foo":{"type":"array"}}`), "/properties/foo/items"},
		{"items bad keyword", obj(`{"foo":{"type":"array","items":{"type":"string","default":"x"}}}`), "/properties/foo/items/default"},
		{"items minimum", obj(`{"foo":{"type":"array","items":{"type":"string","minimum":1}}}`), "/properties/foo/items/minimum"},
		{"array unknown keyword", obj(`{"foo":{"type":"array","items":{"type":"string"},"contains":{}}}`), "/properties/foo/contains"},
		{"default string for integer", obj(`{"foo":{"type":"integer","default":"1"}}`), "/properties/foo/default"},
		{"default fractional integer", obj(`{"foo":{"type":"integer","default":1.5}}`), "/properties/foo/default"},
		{"default number for string", obj(`{"foo":{"type":"string","default":1}}`), "/properties/foo/default"},
		{"default string for boolean", obj(`{"foo":{"type":"boolean","default":"false"}}`), "/properties/foo/default"},
		{"default non-array", obj(`{"foo":{"type":"array","items":{"type":"string"},"default":"a"}}`), "/properties/foo/default"},
		{"default array of ints", obj(`{"foo":{"type":"array","items":{"type":"string"},"default":[1]}}`), "/properties/foo/default"},
		{"pointer escaping", obj(`{"a/b":{"type":"string","oneOf":[]}}`), "/properties/a~1b/oneOf"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckSettingsSchema(json.RawMessage(c.schema))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.HasPrefix(err.Error(), "config_schema: ") || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %q, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestSettingsSchemaRealManifests(t *testing.T) {
	for _, f := range []string{"rako", "sonos"} {
		t.Run(f, func(t *testing.T) {
			b, err := os.ReadFile("testdata/" + f + ".config_schema.json")
			if err != nil {
				t.Fatal(err)
			}
			if err := CheckSettingsSchema(b); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSettingsFormSubsetDocumented(t *testing.T) {
	for _, s := range []string{"$ref", "oneOf", "ipv4", "uniqueItems", "additionalProperties"} {
		if !strings.Contains(SettingsFormSubset, s) {
			t.Errorf("doc misses %s", s)
		}
	}
}
