package v1events

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	// The mirror types the events decode into (tools/mirror_wire.py).
	_ "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	_ "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// sdkAttributes are the attributes the Cosmos SDK adds to every event of a
// transaction message (msg_index) or of a block phase (mode). They are not
// fields of the typed event, and mode's value is not JSON.
var sdkAttributes = map[string]bool{"msg_index": true, "mode": true}

// lookupEventType resolves a typed event name ("task.v1.EventV1PanelAssigned",
// a leading "/" is accepted) to its mirror message type. Only messages whose
// name starts with "Event" are events.
func lookupEventType(typeURL string) (protoreflect.MessageType, string, error) {
	name := strings.TrimPrefix(strings.TrimSpace(typeURL), "/")
	if name == "" {
		return nil, "", fmt.Errorf("v1events: empty event type")
	}
	mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName(name))
	if err != nil {
		return nil, "", fmt.Errorf("v1events: event type %q is not in the nexus proto mirror: %w", name, err)
	}
	if !strings.HasPrefix(string(mt.Descriptor().Name()), "Event") {
		return nil, "", fmt.Errorf("v1events: %q is not an event message", name)
	}
	return mt, name, nil
}

// decodeTyped rebuilds a typed event from its ABCI attributes. The SDK emits a
// typed event (EmitTypedEvent) as one attribute per field: the key is the proto
// field name and the value the field's ProtoJSON fragment. The fragments are
// put back into one JSON object and unmarshalled into the mirror type; fields
// the mirror does not know are dropped (a newer chain may add some).
//
// It returns the attributes it used, keyed by field name, as raw JSON.
func decodeTyped(mt protoreflect.MessageType, raw []rawAttribute) (proto.Message, map[string]string, error) {
	msg, attrs, err := decodeAttributes(mt, raw, func(s string) (string, bool) { return s, true })
	if err == nil {
		return msg, attrs, nil
	}
	// CometBFT 0.34 returned keys and values in base64.
	if msg64, attrs64, err64 := decodeAttributes(mt, raw, base64Text); err64 == nil {
		return msg64, attrs64, nil
	}
	return nil, attrs, err
}

func decodeAttributes(mt protoreflect.MessageType, raw []rawAttribute, text func(string) (string, bool)) (proto.Message, map[string]string, error) {
	attrs := make(map[string]string, len(raw))
	var buf bytes.Buffer
	buf.WriteByte('{')
	first := true
	for _, a := range raw {
		key, ok := text(a.Key)
		if !ok {
			return nil, nil, fmt.Errorf("v1events: undecodable attribute key")
		}
		value, ok := text(a.Value)
		if !ok {
			return nil, nil, fmt.Errorf("v1events: undecodable attribute %q", key)
		}
		if sdkAttributes[key] {
			continue
		}
		attrs[key] = value
		if !json.Valid([]byte(value)) {
			return nil, attrs, fmt.Errorf("v1events: attribute %q is not a ProtoJSON fragment", key)
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		k, _ := json.Marshal(key)
		buf.Write(k)
		buf.WriteByte(':')
		buf.WriteString(value)
	}
	buf.WriteByte('}')
	msg := mt.New().Interface()
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(buf.Bytes(), msg); err != nil {
		return nil, attrs, fmt.Errorf("v1events: decode %s: %w", mt.Descriptor().FullName(), err)
	}
	return msg, attrs, nil
}
