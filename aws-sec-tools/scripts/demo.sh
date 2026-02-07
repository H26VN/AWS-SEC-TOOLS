#!/bin/bash
set -e

# Define root directory
ROOT_DIR=$(pwd)
OUT_DIR="$ROOT_DIR/out"
DATA_DIR="$ROOT_DIR/datasets"

echo "=== Starting Demo ==="
echo "Root Dir: $ROOT_DIR"

# Clean and Create output directories
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/iam_audit"
mkdir -p "$OUT_DIR/cloudtrail"

# Setup Python Path
export PYTHONPATH=$PYTHONPATH:$ROOT_DIR/py/iam_rules/src:$ROOT_DIR/py/trail_detections/src

# --- IAM Section ---
echo ""
echo "[1/4] Running IAM Audit (Go)..."
cd "$ROOT_DIR/go/iam-audit"
# Ensure dependencies are tidy
go mod tidy
go run main.go --input "$DATA_DIR/iam" --output "$OUT_DIR/iam_audit/findings.json"

echo "[2/4] Generating IAM Report (Python)..."
cd "$ROOT_DIR"
python3 -m iam_rules --input "$OUT_DIR/iam_audit/findings.json" --output "$OUT_DIR/iam_audit/report.md"

# --- CloudTrail Section ---
echo ""
echo "[3/4] Normalizing CloudTrail (Go)..."
cd "$ROOT_DIR/go/trail-normalize"
go mod tidy
go run main.go --input "$DATA_DIR/cloudtrail" --output "$OUT_DIR/cloudtrail/normalized.jsonl"

echo "[4/4] Generating CloudTrail Detections (Python)..."
cd "$ROOT_DIR"
python3 -m trail_detections --input "$OUT_DIR/cloudtrail/normalized.jsonl" --output-dir "$OUT_DIR/cloudtrail"

echo ""
echo "=== Demo Complete ==="
echo "Output files generated in $OUT_DIR:"
ls -R "$OUT_DIR"
