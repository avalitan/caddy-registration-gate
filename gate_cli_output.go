package registrationgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"unicode"
)

func printGateRead(out io.Writer, spec gateReadSpec, result gateCLIResponse, asJSON bool) error {
	if asJSON {
		if len(result.JSON) == 0 {
			return nil
		}
		_, err := fmt.Fprintln(out, string(bytes.TrimSpace(result.JSON)))
		return err
	}
	data := result.Data
	if spec.path == "/health" && result.Status == 503 {
		data = result.Details
	}
	if len(data) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	fields := strings.Fields(spec.fields)
	writer := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if spec.list {
		var rows []map[string]any
		if err := decoder.Decode(&rows); err != nil {
			return errors.New("invalid inventory data from Caddy Admin API")
		}
		headings := make([]string, len(fields))
		for index, field := range fields {
			headings[index] = gateHeading(field)
		}
		fmt.Fprintln(writer, strings.Join(headings, "\t"))
		for _, row := range rows {
			values := make([]string, len(fields))
			for index, field := range fields {
				values[index] = gateField(row, field)
			}
			fmt.Fprintln(writer, strings.Join(values, "\t"))
		}
	} else {
		var row map[string]any
		if err := decoder.Decode(&row); err != nil {
			return errors.New("invalid inspection data from Caddy Admin API")
		}
		fmt.Fprintln(writer, "FIELD\tVALUE")
		for _, field := range fields {
			fmt.Fprintf(writer, "%s\t%s\n", gateHeading(field), gateField(row, field))
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	if result.NextCursor != "" {
		_, err := fmt.Fprintf(out, "Next cursor %s\n", gateCell(result.NextCursor))
		return err
	}
	return nil
}

func gateHeading(field string) string {
	return strings.ToUpper(strings.NewReplacer("_", " ", ".", " ").Replace(field))
}

func gateField(row map[string]any, field string) string {
	var value any = row
	for _, part := range strings.Split(field, ".") {
		object, _ := value.(map[string]any)
		value = object[part]
	}
	if value == nil {
		return "-"
	}
	if s, ok := value.(string); ok {
		return gateCell(s)
	}
	encoded, _ := json.Marshal(value)
	return gateCell(string(encoded))
}

func gateCell(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
}
