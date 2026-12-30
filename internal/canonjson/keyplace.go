package canonjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// KeyPlace is where in the params of a tools/call the key of the call goes: the
// member Name of arguments or of _meta.
type KeyPlace struct{ Member, Name string }

// MetaIntentKey is the params._meta member in which a harness names the intent of a
// tools/call. It says the same as the header X-Seigo-Key, for clients that cannot set
// headers. Seigo reads it and does not pass it on.
const MetaIntentKey = "io.seigo/intent-key"

const maxIntentKey = 1024

// ErrIntentKey is returned for a key in a tools/call that cannot be read.
var ErrIntentKey = errors.New("the key in the call must be a text of 1 to 1024 bytes that is not blank")

// members reads a JSON object. An absent or null one is empty.
func members(raw json.RawMessage) (map[string]json.RawMessage, error) {
	m := map[string]json.RawMessage{}
	if b := bytes.TrimSpace(raw); len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return m, nil
	}
	err := json.Unmarshal(raw, &m)
	return m, err
}

// CallKeys returns the keys that the params of a tools/call have: the one in _meta,
// and the one at place, if place is not nil.
func CallKeys(params json.RawMessage, place *KeyPlace) ([]string, error) {
	p, err := members(params)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIntentKey, err)
	}
	places := []KeyPlace{{"_meta", MetaIntentKey}}
	if place != nil {
		places = append(places, *place)
	}
	var keys []string
	for _, at := range places {
		in, err := members(p[at.Member])
		if err != nil {
			return nil, fmt.Errorf("%w: %s is not an object", ErrIntentKey, at.Member)
		}
		raw, ok := in[at.Name]
		if !ok {
			continue
		}
		var key string
		if json.Unmarshal(raw, &key) != nil || len(key) > maxIntentKey || len(bytes.TrimSpace([]byte(key))) == 0 {
			return nil, fmt.Errorf("%w (%s.%s)", ErrIntentKey, at.Member, at.Name)
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// CarryKey returns the tools/call body as the server gets it: with key at place, if
// place is not nil, and without MetaIntentKey, which no server knows. A body that needs
// neither stays as it is, byte for byte.
func CarryKey(body []byte, place *KeyPlace, key string) ([]byte, error) {
	msg, err := members(body)
	if err != nil {
		return nil, err
	}
	params, err := members(msg["params"])
	if err != nil {
		return nil, err
	}
	changed := false
	if meta, err := members(params["_meta"]); err == nil {
		if _, ok := meta[MetaIntentKey]; ok {
			delete(meta, MetaIntentKey)
			if params["_meta"], err = json.Marshal(meta); err != nil {
				return nil, err
			}
			if len(meta) == 0 {
				delete(params, "_meta")
			}
			changed = true
		}
	}
	if place != nil {
		in, err := members(params[place.Member])
		if err != nil {
			return nil, fmt.Errorf("params.%s is not an object, so the key cannot go into it: %w", place.Member, err)
		}
		if in[place.Name], err = json.Marshal(key); err != nil {
			return nil, err
		}
		if params[place.Member], err = json.Marshal(in); err != nil {
			return nil, err
		}
		changed = true
	}
	if !changed {
		return body, nil
	}
	if msg["params"], err = json.Marshal(params); err != nil {
		return nil, err
	}
	return json.Marshal(msg)
}
