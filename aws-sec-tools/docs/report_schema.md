# Security Reports Schema

## IAM Findings Schema (findings.json)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "array",
  "items": {
    "type": "object",
    "properties": {
      "filePath": { "type": "string" },
      "policyName": { "type": "string" },
      "issueType": { "type": "string", "enum": ["OverlyPermissive", "Safe", "Unknown"] },
      "details": { "type": "string" }
    },
    "required": ["filePath", "policyName", "issueType", "details"]
  }
}
```

## CloudTrail Normalized Schema (normalized.jsonl)

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "properties": {
    "timestamp": { "type": "string", "format": "date-time" },
    "actor": { "type": "string" },
    "eventSource": { "type": "string" },
    "eventName": { "type": "string" },
    "sourceIP": { "type": "string" },
    "userAgent": { "type": "string" },
    "rawEventId": { "type": "string" }
  },
  "required": ["timestamp", "actor", "eventSource", "eventName", "sourceIP", "rawEventId"]
}
```

## CloudTrail Detections Schema (detections.json)
```json
{
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "severity": { "type": "string", "enum": ["Low", "Medium", "High", "Critical"] },
            "detectionType": { "type": "string" },
            "description": { "type": "string" },
            "eventId": { "type": "string" }, 
            "actor": { "type": "string" }
        },
        "required": ["severity", "detectionType", "description", "eventId", "actor"]
    }
}
```
