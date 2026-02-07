package normalize

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeEvent(t *testing.T) {
	raw := RawCloudTrailEvent{
		EventTime:       "2023-01-01T12:00:00Z",
		EventSource:     "signin.amazonaws.com",
		EventName:       "ConsoleLogin",
		AwsRegion:       "us-east-1",
		SourceIPAddress: "1.2.3.4",
	}
	raw.UserIdentity.Type = "IAMUser"
	raw.UserIdentity.Arn = "arn:aws:iam::123:user/test"

	norm := NormalizeEvent(raw)

	if norm.EventName != "ConsoleLogin" {
		t.Errorf("Expected event name ConsoleLogin, got %s", norm.EventName)
	}
	if norm.UserType != "IAMUser" {
		t.Errorf("Expected user type IAMUser, got %s", norm.UserType)
	}
}

func TestProcessInput(t *testing.T) {
	// Setup temporary output file
	tmpDir := t.TempDir()
	outFile := filepath.Join(tmpDir, "output.jsonl")
	
	// Determine absolute path to testdata/sample.json
	// Assuming test runs from the package directory internal/normalize
	// We need to go up to find testdata
	wd, _ := os.Getwd()
	// Adjust path based on where we think the test is running. 
	// Usually `go test ./...` runs in the package dir.
	// So ../../testdata/sample.json
	inputPath := filepath.Join(wd, "../../testdata/sample.json")
	
	// Create a dummy file if not exists, just in case (though we created it in Step 1)
	// But let's create a temp input file to be safe and independent
	inputContent := `{
    "Records": [
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "Root",
                "arn": "arn:aws:iam::123:root"
            },
            "eventTime": "2023-01-01T12:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "eventName": "ListBuckets",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "192.168.1.1"
        }
    ]
}`
	tmpInput := filepath.Join(tmpDir, "input.json")
	os.WriteFile(tmpInput, []byte(inputContent), 0644)

	err := ProcessInput(tmpInput, outFile)
	if err != nil {
		t.Fatalf("ProcessInput failed: %v", err)
	}

	// Read output
	content, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("Failed to read output: %v", err)
	}

	var result NormalizedEvent
	if err := json.Unmarshal(content, &result); err != nil {
		t.Fatalf("Failed to unmarshal result: %v", err)
	}

	if result.EventName != "ListBuckets" {
		t.Errorf("Expected EventName ListBuckets, got %s", result.EventName)
	}
}
