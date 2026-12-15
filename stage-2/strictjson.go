package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"unicode/utf8"
)

// isStrictIntString checks \A(0|-?[1-9][0-9]*)\z without regex overhead.
func isStrictIntString(s string) bool {
	if len(s) == 0 {
		return false
	}
	if s == "0" {
		return true
	}
	idx := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		idx = 1
	}
	if s[idx] < '1' || s[idx] > '9' {
		return false
	}
	for i := idx + 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// JKind identifies the exact JSON token/value type.
type JKind int

const (
	JNull JKind = iota
	JBool
	JNumber
	JString
	JArray
	JObject
)

// JValue is a strict JSON AST node that preserves exact types, detects duplicate
// object keys, rejects unknown fields case-sensitively, and produces canonical JSON.
type JValue struct {
	Kind JKind
	Bool bool
	Num  string
	Str  string
	Arr  []JValue
	Obj  map[string]JValue
}

// ParseStrictJSON parses raw JSON bytes into a JValue, rejecting:
// - invalid UTF-8
// - malformed JSON or trailing bytes/tokens
// - duplicate keys in any JSON object
func ParseStrictJSON(raw []byte) (JValue, error) {
	if !utf8.Valid(raw) {
		return JValue{}, fmt.Errorf("invalid UTF-8 in request body")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := readJValue(dec)
	if err != nil {
		return JValue{}, err
	}
	// Ensure no trailing token exists after root value.
	if tok, err := dec.Token(); err != io.EOF {
		return JValue{}, fmt.Errorf("unexpected trailing JSON token: %v (%v)", tok, err)
	}
	return val, nil
}

func readJValue(dec *json.Decoder) (JValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return JValue{}, err
	}
	return readJValueFromToken(dec, tok)
}

func readJValueFromToken(dec *json.Decoder, tok json.Token) (JValue, error) {
	switch t := tok.(type) {
	case nil:
		return JValue{Kind: JNull}, nil
	case bool:
		return JValue{Kind: JBool, Bool: t}, nil
	case json.Number:
		return JValue{Kind: JNumber, Num: string(t)}, nil
	case string:
		return JValue{Kind: JString, Str: t}, nil
	case json.Delim:
		switch t {
		case '[':
			arr := make([]JValue, 0)
			for dec.More() {
				elem, err := readJValue(dec)
				if err != nil {
					return JValue{}, err
				}
				arr = append(arr, elem)
			}
			endTok, err := dec.Token()
			if err != nil {
				return JValue{}, err
			}
			if d, ok := endTok.(json.Delim); !ok || d != ']' {
				return JValue{}, fmt.Errorf("expected closing ']'")
			}
			return JValue{Kind: JArray, Arr: arr}, nil
		case '{':
			obj := make(map[string]JValue)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return JValue{}, err
				}
				key, ok := keyTok.(string)
				if !ok {
					return JValue{}, fmt.Errorf("expected object key string")
				}
				if _, exists := obj[key]; exists {
					return JValue{}, fmt.Errorf("duplicate object key %q", key)
				}
				val, err := readJValue(dec)
				if err != nil {
					return JValue{}, err
				}
				obj[key] = val
			}
			endTok, err := dec.Token()
			if err != nil {
				return JValue{}, err
			}
			if d, ok := endTok.(json.Delim); !ok || d != '}' {
				return JValue{}, fmt.Errorf("expected closing '}'")
			}
			return JValue{Kind: JObject, Obj: obj}, nil
		default:
			return JValue{}, fmt.Errorf("unexpected delimiter %v", t)
		}
	default:
		return JValue{}, fmt.Errorf("unexpected JSON token %T", tok)
	}
}

// CanonicalJSON renders a deterministic JSON string with object keys sorted
// lexicographically and no insignificant whitespace.
func (v JValue) CanonicalJSON() string {
	var buf bytes.Buffer
	v.writeCanonical(&buf)
	return buf.String()
}

func (v JValue) writeCanonical(buf *bytes.Buffer) {
	switch v.Kind {
	case JNull:
		buf.WriteString("null")
	case JBool:
		if v.Bool {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case JNumber:
		// Normalize integer/number representation if needed.
		if i, err := strconv.ParseInt(v.Num, 10, 64); err == nil && isStrictIntString(v.Num) {
			buf.WriteString(strconv.FormatInt(i, 10))
		} else {
			buf.WriteString(v.Num)
		}
	case JString:
		b, _ := json.Marshal(v.Str)
		buf.Write(b)
	case JArray:
		buf.WriteByte('[')
		for i, elem := range v.Arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			elem.writeCanonical(buf)
		}
		buf.WriteByte(']')
	case JObject:
		buf.WriteByte('{')
		keys := make([]string, 0, len(v.Obj))
		for k := range v.Obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			buf.Write(kb)
			buf.WriteByte(':')
			v.Obj[k].writeCanonical(buf)
		}
		buf.WriteByte('}')
	}
}

// RequireObject ensures v is a JSON object and every key in v.Obj is in allowedKeys
// (exact case-sensitive match).
func (v JValue) RequireObject(allowedKeys ...string) (map[string]JValue, error) {
	if v.Kind != JObject {
		return nil, fmt.Errorf("expected JSON object")
	}
	allowed := make(map[string]struct{}, len(allowedKeys))
	for _, k := range allowedKeys {
		allowed[k] = struct{}{}
	}
	for k := range v.Obj {
		if _, ok := allowed[k]; !ok {
			return nil, fmt.Errorf("unknown field %q", k)
		}
	}
	return v.Obj, nil
}

func GetRequiredString(obj map[string]JValue, key string) (string, error) {
	val, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("missing required field %q", key)
	}
	if val.Kind != JString {
		return "", fmt.Errorf("field %q must be a string", key)
	}
	return val.Str, nil
}

func GetOptionalString(obj map[string]JValue, key string) (string, bool, error) {
	val, ok := obj[key]
	if !ok {
		return "", false, nil
	}
	if val.Kind != JString {
		return "", true, fmt.Errorf("field %q must be a string", key)
	}
	return val.Str, true, nil
}

// GetRequiredNullableString requires the key to be present, with value either string or null.
func GetRequiredNullableString(obj map[string]JValue, key string) (*string, error) {
	val, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing required field %q", key)
	}
	if val.Kind == JNull {
		return nil, nil
	}
	if val.Kind != JString {
		return nil, fmt.Errorf("field %q must be a string or null", key)
	}
	s := val.Str
	return &s, nil
}

func GetRequiredNullableInt64(obj map[string]JValue, key string, minVal, maxVal int64) (*int64, error) {
	val, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing required field %q", key)
	}
	if val.Kind == JNull {
		return nil, nil
	}
	n, err := parseStrictInt(val, minVal, maxVal)
	if err != nil {
		return nil, fmt.Errorf("field %q: %w", key, err)
	}
	return &n, nil
}

func GetRequiredInt64(obj map[string]JValue, key string, minVal, maxVal int64) (int64, error) {
	val, ok := obj[key]
	if !ok {
		return 0, fmt.Errorf("missing required field %q", key)
	}
	n, err := parseStrictInt(val, minVal, maxVal)
	if err != nil {
		return 0, fmt.Errorf("field %q: %w", key, err)
	}
	return n, nil
}

func GetOptionalInt64(obj map[string]JValue, key string, minVal, maxVal int64) (int64, bool, error) {
	val, ok := obj[key]
	if !ok {
		return 0, false, nil
	}
	n, err := parseStrictInt(val, minVal, maxVal)
	if err != nil {
		return 0, true, fmt.Errorf("field %q: %w", key, err)
	}
	return n, true, nil
}

func GetRequiredArray(obj map[string]JValue, key string) ([]JValue, error) {
	val, ok := obj[key]
	if !ok {
		return nil, fmt.Errorf("missing required field %q", key)
	}
	if val.Kind != JArray {
		return nil, fmt.Errorf("field %q must be an array", key)
	}
	return val.Arr, nil
}

func GetOptionalArray(obj map[string]JValue, key string) ([]JValue, bool, error) {
	val, ok := obj[key]
	if !ok {
		return nil, false, nil
	}
	if val.Kind != JArray {
		return nil, true, fmt.Errorf("field %q must be an array", key)
	}
	return val.Arr, true, nil
}

func parseStrictInt(val JValue, minVal, maxVal int64) (int64, error) {
	if val.Kind != JNumber {
		return 0, fmt.Errorf("expected integer")
	}
	if !isStrictIntString(val.Num) {
		return 0, fmt.Errorf("expected exact integer, got %q", val.Num)
	}
	n, err := strconv.ParseInt(val.Num, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("integer overflow: %q", val.Num)
	}
	if n < minVal || n > maxVal {
		return 0, fmt.Errorf("value %d out of range [%d, %d]", n, minVal, maxVal)
	}
	return n, nil
}
