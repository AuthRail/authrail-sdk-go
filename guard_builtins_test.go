package authrail

import (
	"context"
	"strings"
	"testing"
)

// Pin boundaries so a longer identifier is not silently treated as a supported
// credential, while recognized credentials cannot escape local redaction.
func TestCredentialFormatV1Boundaries(t *testing.T) {
	github := "ghp_" + strings.Repeat("a", 36)
	cases := []struct {
		name, text string
		found      bool
	}{
		{"ordinary text", "Send the public invoice status", false},
		{"short key", "ghp_" + strings.Repeat("a", 35), false},
		{"longer token", github + "a", false},
		{"identifier prefix", "_" + github, false},
		{"identifier suffix", github + "_", false},
		{"bounded token", "token=(" + github + ")", true},
		{"unicode boundary", "é" + github + "é", true},
		{"fine grained", "github_pat_" + strings.Repeat("A_", 41), true},
		{"aws", "ASIA" + strings.Repeat("9", 16), true},
		{"aws lowercase", "AKIA" + strings.Repeat("a", 16), false},
		{"later token", "_" + github + " then " + github, true},
	}
	for _, prefix := range []string{"gho_", "ghu_", "ghs_", "ghr_"} {
		cases = append(cases, struct {
			name, text string
			found      bool
		}{prefix, prefix + strings.Repeat("7", 36), true})
	}
	for _, kind := range []string{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"} {
		cases = append(cases, struct {
			name, text string
			found      bool
		}{kind, "before\n-----BEGIN " + kind + "-----\nafter", true})
	}
	for _, example := range cases {
		if credentialFormatV1(example.text) != example.found {
			t.Errorf("%s: credential classification differs from pinned format", example.name)
		}
		output, err := credentialRedactionHandler().Process(context.Background(), example.text)
		expected := example.text
		if example.found {
			expected = "[REDACTED]"
		}
		if err != nil || output != expected {
			t.Errorf("%s: credential processing did not preserve the reviewed whole-field behavior", example.name)
		}
	}
}

// The exact reviewed target is processed; invalid or unsupported formats stay
// unchanged, and application code cannot replace a reserved implementation.
func TestSensitiveDataBuiltinProcessing(t *testing.T) {
	cases := []struct {
		text        string
		email, card bool
	}{
		{"Contact jane.doe+test@example.co.uk.", true, false}, {"a@EXAMPLE.COM", true, false},
		{"a..b@example.com", false, false}, {"a.@example.com", false, false}, {"a@example.c", false, false},
		{"_name@example.com", false, false}, {"name@example.com_", false, false},
		{strings.Repeat("a", 65) + "@example.com", false, false},
		{"Card 4111 1111 1111 1111.", false, true}, {"378282246310005", false, true},
		{"4242-4242-4242-4242", false, true}, {"4111111111111112", false, false},
		{"0000000000000000", false, false}, {"41111111111111111111", false, false},
		{"４１１１１１１１１１１１１１１１", false, false}, {"ordinary reply", false, false},
	}
	handlers, err := registeredGuardHandlers(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sample := range cases {
		if emailAddressV1(sample.text) != sample.email || paymentCardV1(sample.text) != sample.card {
			t.Fatalf("sensitive-data classification mismatch for %q", sample.text)
		}
		for _, handler := range handlers {
			if _, expanded := targetedVersionsV3[handler.ID]; expanded {
				continue
			}
			if _, targeted := targetedVersionsV2[handler.ID]; targeted {
				continue
			}
			expected := sample.text
			if handler.ID == emailRedactionHandlerID && sample.email || handler.ID == paymentCardRedactionHandlerID && sample.card {
				expected = "[REDACTED]"
			}
			if handler.ID == fieldWithholdingHandlerID {
				expected = "[WITHHELD]"
			}
			output, err := handler.Process(context.Background(), sample.text)
			if err != nil || output != expected {
				t.Fatal("reserved processor did not apply the reviewed whole-field transformation")
			}
		}
	}
	for _, id := range []string{credentialRedactionHandlerID, emailRedactionHandlerID, paymentCardRedactionHandlerID, fieldWithholdingHandlerID} {
		kind := "sanitize"
		if id == credentialRedactionHandlerID {
			kind = "transform"
		}
		if _, err := registeredGuardHandlers([]GuardHandler{{ID: id, Version: strings.Repeat("f", 64), Kind: kind, Process: func(_ context.Context, text string) (string, error) { return text, nil }}}); err == nil {
			t.Fatalf("reserved processor %s was replaced", id)
		}
	}
}
