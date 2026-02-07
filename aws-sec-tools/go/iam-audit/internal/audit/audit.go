package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Policy struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

type Statement struct {
	Sid       string                 `json:"Sid"`
	Effect    string                 `json:"Effect"`
	Principal json.RawMessage        `json:"Principal"` // Can be string, map, or *
	Action    json.RawMessage        `json:"Action"`    // string or []string
	Resource  json.RawMessage        `json:"Resource"`  // string or []string
	Condition map[string]interface{} `json:"Condition"`
}

type Finding struct {
	PolicyFile     string `json:"policy_file"`
	FindingID      string `json:"finding_id"`
	Title          string `json:"title"`
	Severity       string `json:"severity"`
	Description    string `json:"description"`
	Evidence       string `json:"evidence"`
	Recommendation string `json:"recommendation"`
}

// Helper to parse string or list of strings
func parseStringOrList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list, nil
	}
	return nil, fmt.Errorf("unable to parse string or list")
}

// Check policies for risks
func AuditPolicy(filePath string, data []byte) ([]Finding, error) {
	var policy Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, err
	}

	var findings []Finding
	fileName := filepath.Base(filePath)

	for i, stmt := range policy.Statement {
		if stmt.Effect != "Allow" {
			continue
		}

		actions, _ := parseStringOrList(stmt.Action)
		resources, _ := parseStringOrList(stmt.Resource)

		// Check 1: Action contains * (wildcard action)
		for _, action := range actions {
			if action == "*" || (strings.Contains(action, "*") && len(action) < 6) { // Heuristic short wildcard
				findings = append(findings, Finding{
					PolicyFile:     fileName,
					FindingID:      "IAM-101",
					Title:          "Broad Wildcard Action",
					Severity:       "High",
					Description:    fmt.Sprintf("Statement allows broad action: %s", action),
					Evidence:       fmt.Sprintf("Sid: %s, Action: %s", stmt.Sid, action),
					Recommendation: "Restrict actions to least privilege.",
				})
			}
		}

		// Check 2: Resource * with sensitive actions (iam, sts, s3, kms)
		isSensitiveAction := false
		for _, action := range actions {
			lowerAction := strings.ToLower(action)
			if strings.HasPrefix(lowerAction, "iam:") || 
			   strings.HasPrefix(lowerAction, "sts:") || 
			   strings.HasPrefix(lowerAction, "s3:") || 
			   strings.HasPrefix(lowerAction, "kms:") {
				isSensitiveAction = true
				break
			}
			if action == "*" {
				isSensitiveAction = true
			}
		}

		hasWildcardResource := false
		for _, res := range resources {
			if res == "*" {
				hasWildcardResource = true
				break
			}
		}

		if isSensitiveAction && hasWildcardResource {
			findings = append(findings, Finding{
				PolicyFile:     fileName,
				FindingID:      "IAM-102",
				Title:          "Sensitive Action on All Resources",
				Severity:       "Critical",
				Description:    "Statement allows sensitive actions on all resources (*).",
				Evidence:       fmt.Sprintf("Sid: %s, Actions: %v, Resource: *", stmt.Sid, actions),
				Recommendation: "Scope down resource access to specific ARNs.",
			})
		}

		// Check 3: Trust policy allow Principal * or wide account
		if len(stmt.Principal) > 0 {
			isPublicPrincipal := false
			// Check if Principal is just "*"
			var pStr string
			if err := json.Unmarshal(stmt.Principal, &pStr); err == nil {
				if pStr == "*" {
					isPublicPrincipal = true
				}
			} else {
				// Check inside object e.g. {"AWS": "*"}
				var pObj map[string]interface{}
				if err := json.Unmarshal(stmt.Principal, &pObj); err == nil {
					if awsVal, ok := pObj["AWS"]; ok {
						// Could be string or list
						switch v := awsVal.(type) {
						case string:
							if v == "*" {
								isPublicPrincipal = true
							}
						case []interface{}: // JSON unmarshals arrays as []interface{}
							for _, item := range v {
								if s, ok := item.(string); ok && s == "*" {
									isPublicPrincipal = true
								}
							}
						}
					}
				}
			}

			if isPublicPrincipal {
				findings = append(findings, Finding{
					PolicyFile:     fileName,
					FindingID:      "IAM-103",
					Title:          "Overly Permissive Principal",
					Severity:       "Critical",
					Description:    "Statement allows access to any AWS account (Principal: *).",
					Evidence:       fmt.Sprintf("Sid: %s has Principal *", stmt.Sid),
					Recommendation: "Restrict Principal to specific AWS accounts or IAM roles.",
				})
			}
		}
		
		// Check 4: Missing MFA condition for sensitive actions
		// Heuristic: Check if Condition contains "aws:MultiFactorAuthPresent"
		if isSensitiveAction {
			hasMFA := false
			// Extremely naive check by traversing Condition JSON structure as generic map
			// Better logic would check specific keys inside Condition, but structure varies (Boole, StringEquals, etc)
			// Let's just convert condition map to string and check substring for simplicity given the complexity of IAM logic
			condBytes, _ := json.Marshal(stmt.Condition)
			condStr := string(condBytes)
			if strings.Contains(condStr, "aws:MultiFactorAuthPresent") || strings.Contains(condStr, "aws:Mfa") { // aws:MfaAuthPresent is the key usually
				hasMFA = true
			}
			
			// If not having MFA, and it's a critical action like CreateUser, DeleteUser, UpdateLoginProfile...
			// To avoid noise, let's limit "Sensitive" here to IAM write actions or verify heuristics
			isWriteIAM := false
			for _, a := range actions {
				if strings.HasPrefix(strings.ToLower(a), "iam:create") || 
				   strings.HasPrefix(strings.ToLower(a), "iam:delete") || 
				   strings.HasPrefix(strings.ToLower(a), "iam:update") {
					isWriteIAM = true
				}
			}

			if isWriteIAM && !hasMFA {
				findings = append(findings, Finding{
					PolicyFile:     fileName,
					FindingID:      "IAM-104",
					Title:          "Missing MFA for Sensitive Action",
					Severity:       "Medium",
					Description:    "Sensitive IAM write action allowed without MFA condition.",
					Evidence:       fmt.Sprintf("Sid: %s, Action: %v", stmt.Sid, actions),
					Recommendation: "Add Condition for aws:MultiFactorAuthPresent.",
				})
			}
		}
	}
	return findings, nil
}

func ProcessDirectory(inDir, outFile string) error {
	var allFindings []Finding

	err := filepath.Walk(inDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || filepath.Ext(path) != ".json" {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		findings, err := AuditPolicy(path, data)
		if err != nil {
			fmt.Printf("Error auditing %s: %v\n", path, err)
			return nil
		}
		allFindings = append(allFindings, findings...)
		return nil
	})

	if err != nil {
		return err
	}

	outDir := filepath.Dir(outFile)
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return err
	}

	outBytes, err := json.MarshalIndent(allFindings, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(outFile, outBytes, 0644)
}
