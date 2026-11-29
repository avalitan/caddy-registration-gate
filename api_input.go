package registrationgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxAPIBodyBytes = 16 * 1024
const maxJSONDepth = 32

func readJSONObject(w http.ResponseWriter, r *http.Request) (map[string]any, *apiProblem) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	charset := params["charset"]
	if err != nil || mediaType != "application/json" || (charset != "" && !strings.EqualFold(charset, "utf-8")) {
		return nil, invalidInput("content type must be application/json with UTF-8 encoding")
	}
	if wrapped, ok := w.(*auditResponse); ok {
		w = wrapped.ResponseWriter
	}
	reader := http.MaxBytesReader(w, r.Body, maxAPIBodyBytes)
	defer reader.Close()
	data, err := io.ReadAll(reader)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, &apiProblem{http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds 16 KiB"}
	}
	if err != nil || !utf8.Valid(data) {
		return nil, invalidInput("request body must be UTF-8 JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	value, err := readJSONValue(dec, 0)
	if err != nil {
		return nil, invalidInput("request body must contain one valid JSON object with unique keys")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalidInput("request body must contain one valid JSON object with unique keys")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, invalidInput("request body must be a JSON object")
	}
	return object, nil
}

// Read tokens before interpreting the schema so that duplicate keys in any
// nested object are rejected, including keys written with JSON escapes.
func readJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("JSON nesting limit exceeded")
	}
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, fmt.Errorf("invalid object key")
			}
			if _, exists := object[key]; exists {
				return nil, fmt.Errorf("duplicate object key")
			}
			value, err := readJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		_, err := dec.Token()
		return object, err
	case json.Delim('['):
		var array []any
		for dec.More() {
			value, err := readJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		_, err := dec.Token()
		return array, err
	default:
		return token, nil
	}
}

func serviceInput(object map[string]any) (upstreamTarget, *apiProblem) {
	return parseServiceUpstream(object, false)
}

func parseServiceUpstream(object map[string]any, tcp bool) (upstreamTarget, *apiProblem) {
	var target upstreamTarget
	for key := range object {
		if key != "port" && key != "upstream" {
			return target, invalidInput("unknown service field")
		}
	}
	raw, present := object["upstream"]
	if upstream, ok := raw.(map[string]any); ok {
		if value, unix := upstream["unix_socket"]; unix {
			path, valid := value.(string)
			_, portPresent := object["port"]
			if !valid || !canonicalUnixSocket(path) || len(upstream) != 1 || portPresent {
				return target, invalidInput("Unix upstream requires an absolute socket path and no network options")
			}
			return upstreamTarget{unixSocket: path}, nil
		}
	}
	port, ok := object["port"].(json.Number)
	if !ok {
		return target, invalidInput("service port must be an integer between 1 and 65535")
	}
	value, err := port.Int64()
	if err != nil || value < 1 || value > 65535 {
		return target, invalidInput("service port must be an integer between 1 and 65535")
	}
	target.port = int(value)
	if !present {
		return target, nil
	}
	upstream, ok := raw.(map[string]any)
	if !ok {
		return target, invalidInput("upstream must be a JSON object")
	}
	for key := range upstream {
		if key != "host" && key != "protocol" {
			return target, invalidInput("unknown upstream field")
		}
	}
	if value, present := upstream["host"]; present {
		host, ok := value.(string)
		ip, ipErr := netip.ParseAddr(host)
		if !ok || (ipErr != nil && canonicalHostname(host) == "") || ip.Zone() != "" {
			return target, invalidInput("upstream host must be an IP address or hostname")
		}
		target.host = host
	}
	if value, present := upstream["protocol"]; present {
		protocol, ok := value.(string)
		if !ok {
			return target, invalidInput("upstream protocol must be a string")
		}
		if (!tcp && protocol != "http" && protocol != "https") || (tcp && protocol != "tcp") {
			return target, &apiProblem{http.StatusUnprocessableEntity, "unsupported", "upstream protocol is unsupported"}
		}
		target.protocol = protocol
	}
	return target, nil
}

type revisionCondition struct {
	match        int64
	requireEmpty bool
}

func requestedRevision(headers http.Header) (revisionCondition, *apiProblem) {
	match, none := headers.Values("If-Match"), headers.Values("If-None-Match")
	if len(match) > 1 || len(none) > 1 || (len(match) != 0 && len(none) != 0) {
		return revisionCondition{}, invalidInput("supply exactly one revision precondition")
	}
	if len(none) == 1 {
		if none[0] != "*" {
			return revisionCondition{}, invalidInput("If-None-Match must be *")
		}
		return revisionCondition{requireEmpty: true}, nil
	}
	if len(match) == 1 {
		number := strings.TrimSuffix(strings.TrimPrefix(match[0], `"rev-`), `"`)
		revision, err := strconv.ParseInt(number, 10, 64)
		if err != nil || revision < 1 || revisionETag(revision) != match[0] {
			return revisionCondition{}, invalidInput("If-Match must be a single strong revision ETag")
		}
		return revisionCondition{match: revision}, nil
	}
	return revisionCondition{}, nil
}

func revisionETag(revision int64) string {
	return fmt.Sprintf(`"rev-%d"`, revision)
}

func (c revisionCondition) matches(revision int64) bool {
	if c.requireEmpty {
		return revision == 0
	}
	return c.match == 0 || revision == c.match
}
