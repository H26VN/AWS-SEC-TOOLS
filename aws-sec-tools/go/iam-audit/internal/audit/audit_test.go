package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditPolicy_Good(t *testing.T) {
	wd, _ := os.Getwd()
	// Adjust path depending on where test is run. Usually package dir.
	path := filepath.Join(wd, "../../testdata/good.json")
	data, err := os.ReadFile(path)
	if err != nil {
		// Try relative path from root if running from root
		path = "../../testdata/good.json" 
		data, err = os.ReadFile(path)
	}
	if err != nil {
		t.Skip("Skipping because testdata not found")
	}

	findings, err := AuditPolicy(path, data)
	if err != nil {
		t.Fatalf("AuditPolicy error: %v", err)
	}

	if len(findings) > 0 {
		t.Errorf("Expected 0 findings for good policy, got %d", len(findings))
		for _, f := range findings {
			t.Logf("Finding: %s - %s", f.Title, f.Description)
		}
	}
}

func TestAuditPolicy_Bad(t *testing.T) {
	wd, _ := os.Getwd()
	path := filepath.Join(wd, "../../testdata/bad.json")
	data, err := os.ReadFile(path)
	if err != nil {
		// Try relative path
		path = "../../testdata/bad.json"
		data, err = os.ReadFile(path)
	}
	if err != nil {
		t.Skip("Skipping because testdata not found")
	}

	findings, err := AuditPolicy(path, data)
	if err != nil {
		t.Fatalf("AuditPolicy error: %v", err)
	}

	if len(findings) == 0 {
		t.Error("Expected findings for bad policy, got 0")
	}

	// Verify specific findings exist
	foundWildcard := false
	foundPrincipal := false
	foundMFA := false

	for _, f := range findings {
		if f.FindingID == "IAM-101" || f.FindingID == "IAM-102" {
			foundWildcard = true
		}
		if f.FindingID == "IAM-103" {
			foundPrincipal = true
		}
		if f.FindingID == "IAM-104" {
			foundMFA = true
		}
	}

	if !foundWildcard {
		t.Error("Did not find Wildcard finding")
	}
	if !foundPrincipal {
		t.Error("Did not find Principal finding")
	}
	if !foundMFA {
		t.Error("Did not find MFA finding")
	}
}
