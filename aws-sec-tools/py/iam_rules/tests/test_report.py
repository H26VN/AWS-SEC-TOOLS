import os
import json
import pytest
from iam_rules.report import generate_markdown, sort_findings

SAMPLE_FINDINGS = [
    {
        "finding_id": "IAM-101",
        "title": "Broad Action",
        "severity": "High",
        "description": "Allows * action",
        "evidence": "Action: *",
        "recommendation": "Limit action",
        "policy_file": "admin.json"
    },
    {
        "finding_id": "IAM-103",
        "title": "Principal *",
        "severity": "Critical",
        "description": "Allows public access",
        "evidence": "Principal: *",
        "recommendation": "Limit principal",
        "policy_file": "trust.json"
    },
    {
        "finding_id": "IAM-104",
        "title": "Missing MFA",
        "severity": "Medium",
        "description": "No MFA",
        "evidence": "Condition: missing",
        "recommendation": "Add MFA",
        "policy_file": "user.json"
    }
]

def test_sort_findings():
    sorted_list = sort_findings(SAMPLE_FINDINGS)
    # Critical should be first
    assert sorted_list[0]["severity"] == "Critical"
    # High second
    assert sorted_list[1]["severity"] == "High"
    # Medium third
    assert sorted_list[2]["severity"] == "Medium"

def test_report_sections():
    md = generate_markdown(SAMPLE_FINDINGS)
    
    # Check Required Sections
    assert "# IAM Security Audit Report" in md
    assert "## Executive Summary" in md
    assert "## Top 5 Critical Findings" in md
    assert "## Detailed Findings" in md
    
    # Check Summary Table Content
    assert "| Severity | Count |" in md
    assert "| Critical | 1 |" in md
    assert "| High | 1 |" in md
    assert "| Medium | 1 |" in md
    
    # Check Detailed Content
    assert "### [Critical] Principal *" in md
    assert "**ID:** `IAM-103`" in md
    assert "**Evidence:** `Principal: *`" in md

def test_empty_findings():
    md = generate_markdown([])
    assert "Total Findings:** 0" in md
    assert "*No findings detected.*" in md
    assert "*No findings to detail.*" in md

def test_integration_cli(tmp_path):
    # Setup
    input_file = tmp_path / "findings.json"
    output_file = tmp_path / "report.md"
    
    with open(input_file, "w") as f:
        json.dump(SAMPLE_FINDINGS, f)
        
    # Run Main via simple import or subprocess, let's use subprocess to test CLI entry flow logic purely
    # Or just call main() with mocked sys.argv
    import sys
    from iam_rules.main import main
    
    original_argv = sys.argv
    sys.argv = ["iam-rules", "--input", str(input_file), "--output", str(output_file)]
    
    try:
        main()
    finally:
        sys.argv = original_argv
        
    assert output_file.exists()
    content = output_file.read_text()
    assert "# IAM Security Audit Report" in content
