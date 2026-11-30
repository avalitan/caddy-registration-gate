package registrationgate

import (
	"bytes"
	"strings"
	"testing"
)

func TestGateReadOutputPreservesNumbersAndSanitizesTable(t *testing.T) {
	data := []byte(`[{"id":9223372036854775807,"name":"line\u001b\nname","internal":"hidden"}]`)
	result := gateCLIResponse{Data: data, JSON: append(append([]byte(`{"data":`), data...), '}')}
	var out bytes.Buffer
	spec := gateReadSpec{list: true, fields: "id name"}
	if err := printGateRead(&out, spec, result, false); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "9223372036854775807") || strings.ContainsAny(got, "\x1b\t") ||
		strings.Contains(got, "hidden") {
		t.Fatalf("unexpected table output %q", got)
	}
	out.Reset()
	if err := printGateRead(&out, spec, result, true); err != nil || out.String() != string(result.JSON)+"\n" {
		t.Fatalf("JSON output %q, error %v", out.String(), err)
	}
}
