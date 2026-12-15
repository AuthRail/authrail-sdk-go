package authrail

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestTargetedRedactionV2Conformance(t *testing.T) {
	raw, err := os.ReadFile("testdata/targeted-redaction-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text, Expected string
		Mask           int
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	handlers, err := registeredGuardHandlers(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range cases {
		if actual := redactTargetedV2(item.Text, item.Mask); actual != item.Expected {
			t.Fatalf("mask %d: got %q want %q", item.Mask, actual, item.Expected)
		}
		id := "authrail_redact_text_v2_" + string(rune('0'+item.Mask))
		found := false
		for _, handler := range handlers {
			if handler.ID == id {
				found = true
				output, err := handler.Process(context.Background(), item.Text)
				if err != nil || output != item.Expected {
					t.Fatalf("registry processor %s: %q %v", id, output, err)
				}
			}
		}
		if !found {
			t.Fatalf("missing reserved processor %s", id)
		}

	}
}

func TestTargetedRedactionV3Conformance(t *testing.T) {
	raw, err := os.ReadFile("testdata/expanded-redaction-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text, Expected string
		Mask           int
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	handlers, err := registeredGuardHandlers(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases = append(cases, struct {
		Text, Expected string
		Mask           int
	}{Text: "Before sk_test_" + strings.Repeat("c", 24) + " after", Expected: "Before [REDACTED] after", Mask: 1})

	for _, item := range cases {
		if actual := redactTargetedV3(item.Text, item.Mask); actual != item.Expected {
			t.Fatalf("mask %d: got %q want %q", item.Mask, actual, item.Expected)
		}
		id := "authrail_redact_text_v3_" + string(rune('0'+item.Mask))
		found := false
		for _, handler := range handlers {
			if handler.ID == id {
				found = true
				output, err := handler.Process(context.Background(), item.Text)
				if err != nil || output != item.Expected {
					t.Fatalf("registry processor %s: %q %v", id, output, err)
				}
			}
		}
		if !found {
			t.Fatalf("missing reserved processor %s", id)
		}

	}
}
