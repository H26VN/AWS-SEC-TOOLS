import json
import os
import shutil
import pytest
from trail_detections.main import main
from trail_detections.rules import run_detections, generate_timeline

# Sample Input Data
SAMPLE_INPUT = [
    {
        "event_time": "2023-01-01T10:00:00Z",
        "event_name": "CreateAccessKey",
        "user_arn": "arn:aws:iam::123:user/Admin",
        "source_ip_address": "1.2.3.4",
        "request_parameters": {"userName": "Alice"}
    },
    {
        "event_time": "2023-01-01T11:00:00Z",
        "event_name": "StopLogging",
        "user_arn": "arn:aws:iam::123:user/Hacker",
        "source_ip_address": "6.6.6.6",
        "request_parameters": {"Name": "cloudtrail-logs"}
    }
]

def test_run_detections_snapshot():
    detections = run_detections(SAMPLE_INPUT)
    
    assert len(detections) == 2
    
    # Validate first detection
    d1 = next(d for d in detections if d["event_name"] == "CreateAccessKey") # Wait, detections output schema doesn't have event_name directly, it has title etc.
    # We need to map back or search by title.
    
    d1 = next(d for d in detections if d["title"] == "New Access Key Created")
    assert d1["severity"] == "Medium"
    assert d1["actor_arn"] == "arn:aws:iam::123:user/Admin"
    
    d2 = next(d for d in detections if d["title"] == "Logging Disabled/Stopped")
    assert d2["severity"] == "Critical"
    assert d2["actor_arn"] == "arn:aws:iam::123:user/Hacker"

def test_cli_integration(tmp_path):
    # Setup Input
    input_file = tmp_path / "normalized.jsonl"
    with open(input_file, "w") as f:
        for item in SAMPLE_INPUT:
            f.write(json.dumps(item) + "\n")
            
    output_dir = tmp_path / "output"
    
    # Mock sys.argv
    import sys
    sys.argv = ["trail-detections", "--input", str(input_file), "--output-dir", str(output_dir)]
    
    # Run Main
    main()
    
    # Verify Output Files Exist
    assert (output_dir / "detections.json").exists()
    assert (output_dir / "timeline.md").exists()
    
    # Verify Content in Snapshot style (simplified)
    with open(output_dir / "detections.json") as f:
        data = json.load(f)
        assert len(data) == 2
        
    with open(output_dir / "timeline.md") as f:
        content = f.read()
        assert "| 2023-01-01T10:00:00Z | CreateAccessKey |" in content
