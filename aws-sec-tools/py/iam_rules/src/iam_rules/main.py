import argparse
import sys
import os
from .report import load_findings, generate_markdown, write_report

def main():
    parser = argparse.ArgumentParser(description="Generate IAM Security Report")
    parser.add_argument("--input", required=True, help="Path to findings.json")
    parser.add_argument("--output", required=True, help="Path to output report.md")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.input):
        print(f"Error: Input file {args.input} not found.")
        sys.exit(1)
        
    try:
        findings = load_findings(args.input)
        report_content = generate_markdown(findings)
        
        # Ensure output directory exists if provided
        out_dir = os.path.dirname(args.output)
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            
        write_report(report_content, args.output)
        print(f"Report successfully generated at: {args.output}")
        
    except Exception as e:
        print(f"Error generating report: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
