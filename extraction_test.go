package authrail

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func sampleExtractionSource() ExtractionSource {
	return ExtractionSource{SourceVersionID: "00000000-0000-4000-8000-000000000030",
		SourceIdentity: "support.messages", AccountBoundary: "tenant_123",
		Lookup: "message.read", ResultPath: []string{"sensitive"}, ValueType: "boolean",
		ModelID: "model.v1", ModelConfigSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		PromptVersion: "prompt.v1", MaxInputBytes: 4096, MaxOutputBytes: 256,
		Timeout: time.Second}
}

func TestExtractorWaitHonorsParentCancellationWithoutCallbackCooperation(t *testing.T) {
	source := sampleExtractionSource()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	release := make(chan struct{})
	entered := make(chan struct{})
	exited := make(chan struct{})
	defer func() {
		close(release)
		select {
		case <-exited:
		case <-time.After(time.Second):
			t.Error("late extractor remained blocked on its completion send")
		}
	}()
	done := make(chan FactResolution, 1)
	go func() {
		fact, _ := ExtractContextFact(ctx, source, "msg_123", "message:msg_123", time.Now(), []byte("customer note"), func(context.Context, []byte) (ExtractionResult, error) {
			close(entered)
			<-release
			defer close(exited)
			return ExtractionResult{Value: json.RawMessage(`true`), ModelID: source.ModelID, ModelConfigSHA256: source.ModelConfigSHA256, PromptVersion: source.PromptVersion}, nil
		})
		done <- fact
	}()
	<-entered
	cancel()
	select {
	case fact := <-done:
		if fact.Status != "unavailable" || fact.Value != nil || fact.Extraction != nil {
			t.Fatalf("cancelled extractor supplied proof: %+v", fact)
		}
	case <-time.After(750 * time.Millisecond):
		t.Fatal("parent cancellation did not bound wait")
	}
}
