import json
import os
from collections import Counter
from datetime import datetime

SEVERITY_ORDER = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
    "Info": 0
}

def load_findings(filepath):
    """Load findings from a JSON file."""
    with open(filepath, 'r') as f:
        return json.load(f)

def sort_findings(findings):
    """Sort findings by severity (Critical first) then by filename."""
    return sorted(
        findings,
        key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "Info"), 0), x.get("policy_file", "")),
        reverse=True
    )

def generate_markdown(findings):
    """Generate the markdown report content."""
    
    # Calculate stats
    severities = [f.get("severity", "Unknown") for f in findings]
    severity_counts = Counter(severities)
    unique_severities = sorted(severity_counts.keys(), key=lambda x: SEVERITY_ORDER.get(x, 0), reverse=True)
    
    sorted_data = sort_findings(findings)
    total_findings = len(sorted_data)
    
    # 1. Header
    report = [f"# IAM Security Audit Report"]
    report.append(f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    report.append(f"**Total Findings:** {total_findings}\n")
    
    # 2. Executive Summary (Table)
    report.append("## Executive Summary\n")
    report.append("| Severity | Count |")
    report.append("|---|---|")
    for sev in unique_severities:
        report.append(f"| {sev} | {severity_counts[sev]} |")
    report.append("")
    
    # 3. Top 5 Findings
    report.append("## Top 5 Critical Findings\n")
    top_5 = sorted_data[:5]
    if not top_5:
        report.append("*No findings detected.*")
    else:
        for idx, finding in enumerate(top_5, 1):
            title = finding.get("title", "Untitled")
            sev = finding.get("severity", "Unknown")
            fname = finding.get("policy_file", "Unknown")
            report.append(f"{idx}. **[{sev}] {title}** in `{fname}`")
    report.append("")

    # 4. Detailed Findings
    report.append("## Detailed Findings\n")
    if not sorted_data:
        report.append("*No findings to detail.*")
    
    for finding in sorted_data:
        title = finding.get("title", "Untitled")
        sev = finding.get("severity", "Unknown")
        file_path = finding.get("policy_file", "Unknown")
        desc = finding.get("description", "No description provided.")
        evidence = finding.get("evidence", "No evidence provided.")
        rec = finding.get("recommendation", "No recommendation provided.")
        fid = finding.get("finding_id", "N/A")
        
        report.append(f"### [{sev}] {title}")
        report.append(f"- **ID:** `{fid}`")
        report.append(f"- **File:** `{file_path}`")
        report.append(f"- **Description:** {desc}")
        report.append(f"- **Evidence:** `{evidence}`")
        report.append(f"- **Recommendation:** {rec}")
        report.append("---\n")
    
    return "\n".join(report)

def write_report(content, output_path):
    """Write report to file."""
    with open(output_path, 'w') as f:
        f.write(content)
