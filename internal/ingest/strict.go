package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"

	"go.yaml.in/yaml/v4"
)

const DocumentLimit = 8 << 20
const maxDepth = 48

func Read(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, nil
}

func Strict(data []byte, target any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return errors.New("empty document")
	}
	if trimmed[0] != '{' && trimmed[0] != '[' && !json.Valid(trimmed) {
		var err error
		trimmed, err = decodeYAML(trimmed)
		if err != nil {
			return err
		}
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected a document object")
	}
	if err := ValidateJSON(trimmed); err != nil {
		return err
	}
	if err := exactFields(trimmed, reflect.TypeOf(target)); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(trimmed))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return fmt.Errorf("invalid document field or value near byte %d", d.InputOffset())
	}
	return nil
}

func ValidateJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := scan(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("multiple JSON values")
	}
	return nil
}

func scan(d *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errors.New("input nesting exceeds limit")
	}
	value, err := d.Token()
	if err != nil {
		return errors.New("invalid JSON value")
	}
	switch value {
	case json.Delim('{'):
		return scanObject(d, depth)
	case json.Delim('['):
		for d.More() {
			if err := scan(d, depth+1); err != nil {
				return err
			}
		}
		_, err := d.Token()
		return err
	default:
		return nil
	}
}

func scanObject(d *json.Decoder, depth int) error {
	keys := map[string]bool{}
	for d.More() {
		value, err := d.Token()
		key, ok := value.(string)
		if err != nil || !ok || keys[key] {
			return errors.New("invalid or duplicate JSON key")
		}
		keys[key] = true
		if err := scan(d, depth+1); err != nil {
			return err
		}
	}
	_, err := d.Token()
	return err
}

func decodeYAML(data []byte) ([]byte, error) {
	reader := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := reader.Decode(&root); err != nil {
		return nil, errors.New("invalid YAML document")
	}
	if err := validateYAML(&root, 0); err != nil {
		return nil, err
	}
	var next yaml.Node
	if !errors.Is(reader.Decode(&next), io.EOF) {
		return nil, errors.New("multiple YAML documents")
	}
	var value any
	if err := root.Decode(&value); err != nil {
		return nil, errors.New("invalid YAML structure")
	}
	return json.Marshal(value)
}

func validateYAML(n *yaml.Node, depth int) error {
	if depth > maxDepth || n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return errors.New("unsupported YAML nesting, tag, or alias")
	}
	if n.Kind == yaml.MappingNode && !uniqueKeys(n.Content) {
		return errors.New("invalid or duplicate YAML key")
	}
	for _, child := range n.Content {
		if err := validateYAML(child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func uniqueKeys(nodes []*yaml.Node) bool {
	keys := map[string]bool{}
	for i := 0; i < len(nodes); i += 2 {
		key := nodes[i]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || keys[key.Value] {
			return false
		}
		keys[key.Value] = true
	}
	return true
}

func exactFields(data []byte, target reflect.Type) error {
	var value any
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(&value); err != nil {
		return errors.New("invalid document structure")
	}
	if !validFields(value, target) {
		return errors.New("unknown or conflicting document field")
	}
	return nil
}

func validFields(value any, target reflect.Type) bool {
	if target == nil {
		return false
	}
	for target.Kind() == reflect.Pointer {
		target = target.Elem()
	}
	if target == reflect.TypeFor[json.RawMessage]() {
		return true
	}
	switch concrete := value.(type) {
	case map[string]any:
		return validObject(concrete, target)
	case []any:
		return validArray(concrete, target)
	default:
		return true
	}
}

func validObject(value map[string]any, target reflect.Type) bool {
	if target.Kind() == reflect.Map {
		for _, field := range value {
			if !validFields(field, target.Elem()) {
				return false
			}
		}
		return true
	}
	if target.Kind() != reflect.Struct {
		return false
	}
	fields := map[string]reflect.Type{}
	recordFields(target, fields)
	for key, field := range value {
		if !validFields(field, fields[key]) {
			return false
		}
	}
	return true
}

func validArray(value []any, target reflect.Type) bool {
	if target.Kind() != reflect.Slice && target.Kind() != reflect.Array {
		return false
	}
	for _, element := range value {
		if !validFields(element, target.Elem()) {
			return false
		}
	}
	return true
}

func recordFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if !field.IsExported() && !field.Anonymous {
			continue
		}
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		switch {
		case tag == "-":
		case field.Anonymous && tag == "" && field.Type.Kind() == reflect.Struct:
			recordFields(field.Type, out)
		case tag == "":
			out[field.Name] = field.Type
		default:
			out[tag] = field.Type
		}
	}
}
