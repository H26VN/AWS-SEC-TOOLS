# AWS Security Tools / Bộ Công cụ Bảo mật AWS

[English](#english) | [Tiếng Việt](#tiếng-việt)

---

<a name="english"></a>
## 🇬🇧 English

### Overview
**aws-sec-tools** is a mono-repo containing security utilities for AWS, designed to audit IAM policies and detect suspicious activities in CloudTrail logs.

The project consists of:
1.  **IAM Audit (Go):** Scans IAM policies for security risks like over-permissive actions (`*`) or missing MFA.
2.  **IAM Rules (Python):** Generates a Markdown report from IAM audit findings.
3.  **Trail Normalize (Go):** Normalizes raw CloudTrail JSON logs into a standardized JSONL format.
4.  **Trail Detections (Python):** Analyzes normalized logs to detect suspicious events (e.g., stopping logging, public S3 buckets).

### Prerequisites
- **Go** (1.21+)
- **Python** (3.8+)
- **Make** (optional, for running workflows)

### Quick Start
To run the full end-to-end demo using the provided sample datasets:

```bash
make demo
```

This script will:
1.  Audit IAM policies in `datasets/iam`.
2.  Generate a report at `out/iam_audit/report.md`.
3.  Normalize CloudTrail logs in `datasets/cloudtrail`.
4.  Generate detections and a timeline at `out/cloudtrail/`.

### Manual Usage

#### 1. IAM Audit
Scan a directory of IAM policy JSON files.
```bash
cd go/iam-audit
go run main.go --input ../../datasets/iam --output ../../out/iam_audit/findings.json
```

#### 2. Generate IAM Report
Convert findings to a human-readable report.
```bash
# Ensure py/iam_rules/src is in PYTHONPATH
export PYTHONPATH=$PYTHONPATH:$(pwd)/py/iam_rules/src
python -m iam_rules --input out/iam_audit/findings.json --output out/iam_audit/report.md
```

#### 3. Normalize CloudTrail
Convert raw logs to JSON Lines.
```bash
cd go/trail-normalize
go run main.go --input ../../datasets/cloudtrail --output ../../out/cloudtrail/normalized.jsonl
```

#### 4. Run Detections
Detect threats in the normalized logs.
```bash
# Ensure py/trail_detections/src is in PYTHONPATH
export PYTHONPATH=$PYTHONPATH:$(pwd)/py/trail_detections/src
python -m trail_detections --input out/cloudtrail/normalized.jsonl --output-dir out/cloudtrail
```

### Development
Run formatting, linting, and tests for both Go and Python components.

```bash
make fmt   # Format code
make lint  # Lint code
make test  # Run unit tests
make clean # Clean output directory
```

---

<a name="tiếng-việt"></a>
## 🇻🇳 Tiếng Việt

### Giới thiệu
**aws-sec-tools** là một repository chứa các công cụ bảo mật cho AWS, được thiết kế để kiểm toán các chính sách IAM và phát hiện các hoạt động đáng ngờ trong nhật ký CloudTrail.

Dự án bao gồm:
1.  **IAM Audit (Go):** Quét các policy IAM để tìm rủi ro bảo mật như quyền hạn quá rộng (`*`) hoặc thiếu MFA.
2.  **IAM Rules (Python):** Tạo báo cáo Markdown từ kết quả quét IAM.
3.  **Trail Normalize (Go):** Chuẩn hóa nhật ký CloudTrail JSON thô thành định dạng JSONL tiêu chuẩn.
4.  **Trail Detections (Python):** Phân tích nhật ký đã chuẩn hóa để phát hiện sự cố (ví dụ: tắt logging, mở public S3).

### Yêu cầu
- **Go** (1.21 trở lên)
- **Python** (3.8 trở lên)
- **Make** (tùy chọn, để chạy các lệnh tự động)

### Bắt đầu nhanh
Để chạy toàn bộ quy trình demo sử dụng dữ liệu mẫu có sẵn:

```bash
make demo
```

Kịch bản này sẽ:
1.  Kiểm toán IAM policies trong `datasets/iam`.
2.  Tạo báo cáo tại `out/iam_audit/report.md`.
3.  Chuẩn hóa logs CloudTrail trong `datasets/cloudtrail`.
4.  Tạo danh sách phát hiện và timeline tại `out/cloudtrail/`.

### Hướng dẫn sử dụng thủ công

#### 1. Kiểm toán IAM (IAM Audit)
Quét một thư mục chứa các file JSON IAM policy.
```bash
cd go/iam-audit
go run main.go --input ../../datasets/iam --output ../../out/iam_audit/findings.json
```

#### 2. Tạo báo cáo IAM
Chuyển đổi kết quả tìm kiếm thành báo cáo dễ đọc.
```bash
# Đảm bảo py/iam_rules/src nằm trong PYTHONPATH
export PYTHONPATH=$PYTHONPATH:$(pwd)/py/iam_rules/src
python -m iam_rules --input out/iam_audit/findings.json --output out/iam_audit/report.md
```

#### 3. Chuẩn hóa CloudTrail
Chuyển đổi logs thô sang dạng JSON Lines.
```bash
cd go/trail-normalize
go run main.go --input ../../datasets/cloudtrail --output ../../out/cloudtrail/normalized.jsonl
```

#### 4. Chạy phát hiện (Detections)
Phát hiện các mối đe dọa trong logs đã chuẩn hóa.
```bash
# Đảm bảo py/trail_detections/src nằm trong PYTHONPATH
export PYTHONPATH=$PYTHONPATH:$(pwd)/py/trail_detections/src
python -m trail_detections --input out/cloudtrail/normalized.jsonl --output-dir out/cloudtrail
```

### Phát triển (Development)
Chạy định dạng, kiểm tra lỗi cú pháp (lint) và kiểm thử (test) cho cả Go và Python.

```bash
make fmt   # Định dạng code
make lint  # Kiểm tra lỗi (lint)
make test  # Chạy unit tests
make clean # Xóa thư mục output
```
