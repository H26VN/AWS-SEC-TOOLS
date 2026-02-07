import uuid

def run_detections(events):
    detections = []
    
    for ev in events:
        event_name = ev.get("event_name", "")
        # Handle inconsistent field names if normalizer output varies, 
        # but spec says snake_case for normalizer output. checking json keys used in previous step.
        # normalized: event_name, request_parameters (dict/json), etc.
        
        # 1. Create Access Key
        if event_name == "CreateAccessKey":
            detections.append({
                "id": str(uuid.uuid4()),
                "severity": "Medium",
                "title": "New Access Key Created",
                "event_time": ev.get("event_time"),
                "actor_arn": ev.get("user_arn"),
                "source_ip": ev.get("source_ip_address"),
                "evidence": f"Access key created for user {ev.get('request_parameters', {}).get('userName', 'unknown')}"
            })

        # 2. Attach/Put Role Policy
        elif event_name in ["AttachRolePolicy", "PutRolePolicy"]:
            detections.append({
                "id": str(uuid.uuid4()),
                "severity": "High",
                "title": "Role Policy Modified",
                "event_time": ev.get("event_time"),
                "actor_arn": ev.get("user_arn"),
                "source_ip": ev.get("source_ip_address"),
                "evidence": f"Policy attached/put to role: {ev.get('request_parameters', {}).get('roleName', 'unknown')}"
            })

        # 3. Create/Update Login Profile
        elif event_name in ["CreateLoginProfile", "UpdateLoginProfile"]:
             detections.append({
                "id": str(uuid.uuid4()),
                "severity": "High",
                "title": "Console Login Profile Created/Updated",
                "event_time": ev.get("event_time"),
                "actor_arn": ev.get("user_arn"),
                "source_ip": ev.get("source_ip_address"),
                "evidence": f"Login profile modified for user: {ev.get('request_parameters', {}).get('userName', 'unknown')}"
            })

        # 4. S3 Bucket Policy/ACL Public Change (simplified check on event names mainly)
        elif event_name in ["PutBucketPolicy", "PutBucketAcl"]:
            # In a real scenario we'd parse the policy/ACL content. Here we flag the potential.
            detections.append({
                "id": str(uuid.uuid4()),
                "severity": "Critical",
                "title": "S3 Bucket Policy/ACL Changed",
                "event_time": ev.get("event_time"),
                "actor_arn": ev.get("user_arn"),
                "source_ip": ev.get("source_ip_address"),
                "evidence": f"Bucket policy/ACL modified for bucket: {ev.get('request_parameters', {}).get('bucketName', 'unknown')}"
            })

        # 5. Disable/Stop Logging
        elif event_name in ["StopLogging", "DeleteTrail", "StopConfigurationRecorder"]:
            detections.append({
                "id": str(uuid.uuid4()),
                "severity": "Critical",
                "title": "Logging Disabled/Stopped",
                "event_time": ev.get("event_time"),
                "actor_arn": ev.get("user_arn"),
                "source_ip": ev.get("source_ip_address"),
                "evidence": f"Logging service stopped event: {event_name}"
            })

    return detections

def generate_timeline(events):
    # Sort by time
    sorted_events = sorted(events, key=lambda x: x.get("event_time", ""))
    
    lines = []
    lines.append("# CloudTrail Timeline")
    lines.append("")
    lines.append("| Timestamp | Event Name | Actor | Source IP |")
    lines.append("|---|---|---|---|")
    
    for ev in sorted_events:
        lines.append(f"| {ev.get('event_time')} | {ev.get('event_name')} | {ev.get('user_arn')} | {ev.get('source_ip_address')} |")
    
    return "\n".join(lines)
