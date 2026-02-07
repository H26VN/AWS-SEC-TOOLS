import argparse
import json
import os
import sys

# Import logic from same package if structuring this way
from trail_detections.rules import run_detections, generate_timeline

def main():
    parser = argparse.ArgumentParser(description="Generate CloudTrail detections and timeline")
    parser.add_argument("--input", required=True, help="Input normalized.jsonl file")
    parser.add_argument("--output-dir", required=True, help="Output directory for detections.json and timeline.md")
    
    args = parser.parse_args()
    
    if not os.path.exists(args.input):
        print(f"Error: {args.input} not found")
        sys.exit(1)
        
    events = []
    try:
        with open(args.input, 'r') as f:
            for line in f:
                if line.strip():
                    events.append(json.loads(line))
    except Exception as e:
        print(f"Error reading {args.input}: {e}")
        sys.exit(1)
            
    os.makedirs(args.output_dir, exist_ok=True)
    
    # Run Detections
    detections = run_detections(events)
    
    # Write detections.json
    det_path = os.path.join(args.output_dir, "detections.json")
    with open(det_path, 'w') as f:
        json.dump(detections, f, indent=2)
        
    # Generate Timeline
    timeline_content = generate_timeline(events)
    
    # Write timeline.md
    timeline_path = os.path.join(args.output_dir, "timeline.md")
    with open(timeline_path, 'w') as f:
        f.write(timeline_content)
            
    print(f"Detections generated at {det_path}")
    print(f"Timeline generated at {timeline_path}")

if __name__ == "__main__":
    main()
