package normalize

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// RawCloudTrailEvent represents the raw structure of a CloudTrail event
// We only define fields we care about for normalization or that are commonly present
type RawCloudTrailEvent struct {
	EventVersion string `json:"eventVersion"`
	UserIdentity struct {
		Type        string `json:"type"`
		PrincipalID string `json:"principalId"`
		Arn         string `json:"arn"`
		AccountID   string `json:"accountId"`
		AccessKeyID string `json:"accessKeyId"`
		UserName    string `json:"userName"`
	} `json:"userIdentity"`
	EventTime         string          `json:"eventTime"`
	EventSource       string          `json:"eventSource"`
	EventName         string          `json:"eventName"`
	AwsRegion         string          `json:"awsRegion"`
	SourceIPAddress   string          `json:"sourceIPAddress"`
	UserAgent         string          `json:"userAgent"`
	RequestParameters json.RawMessage `json:"requestParameters"`
	ResponseElements  json.RawMessage `json:"responseElements"`
	EventID           string          `json:"eventID"`
	EventType         string          `json:"eventType"`
	RecipientAccount  string          `json:"recipientAccountId"`
}

// NormalizedEvent represents the standardized event structure
type NormalizedEvent struct {
	EventTime         string          `json:"event_time"`
	EventSource       string          `json:"event_source"`
	EventName         string          `json:"event_name"`
	AwsRegion         string          `json:"aws_region"`
	SourceIPAddress   string          `json:"source_ip_address"`
	UserType          string          `json:"user_type"`
	UserArn           string          `json:"user_arn"`
	RequestParameters json.RawMessage `json:"request_parameters,omitempty"`
	ResponseElements  json.RawMessage `json:"response_elements,omitempty"`
}

// CloudTrailFile structure to handle the recursive records or direct array
type CloudTrailFile struct {
	Records []RawCloudTrailEvent `json:"Records"`
}

// NormalizeEvent converts a raw event to a normalized event
func NormalizeEvent(raw RawCloudTrailEvent) NormalizedEvent {
	return NormalizedEvent{
		EventTime:         raw.EventTime,
		EventSource:       raw.EventSource,
		EventName:         raw.EventName,
		AwsRegion:         raw.AwsRegion,
		SourceIPAddress:   raw.SourceIPAddress,
		UserType:          raw.UserIdentity.Type,
		UserArn:           raw.UserIdentity.Arn,
		RequestParameters: raw.RequestParameters,
		ResponseElements:  raw.ResponseElements,
	}
}

// ProcessInput reads input files and writes normalized events to the output file
func ProcessInput(inputPath, outputPath string) error {
	// Create or truncate output file
	outFile, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("failed to create output file: %w", err)
	}
	defer outFile.Close()

	writer := json.NewEncoder(outFile)

	// Define walk function
	walkFn := func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if filepath.Ext(path) != ".json" {
			return nil
		}

		events, err := readEventsList(path)
		if err != nil {
			// Log error but continue processing other files? 
			// For simplicity, we print to stderr and continue
			fmt.Fprintf(os.Stderr, "Error reading file %s: %v\n", path, err)
			return nil
		}

		for _, ev := range events {
			norm := NormalizeEvent(ev)
			// Manual JSONL writing to ensure newlines
			bytes, err := json.Marshal(norm)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error marshalling event from %s: %v\n", path, err)
				continue
			}
			if _, err := outFile.Write(bytes); err != nil {
				return err
			}
			if _, err := outFile.WriteString("\n"); err != nil {
				return err
			}
		}
		return nil
	}

	// Check if input is a file or directory
	info, err := os.Stat(inputPath)
	if err != nil {
		return err
	}

	if info.IsDir() {
		return filepath.Walk(inputPath, walkFn)
	} else {
		return walkFn(inputPath, info, nil)
	}
}

func readEventsList(path string) ([]RawCloudTrailEvent, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	byteValue, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}

	// Try standard CloudTrail format {"Records": [...]}
	var wrapper CloudTrailFile
	if err := json.Unmarshal(byteValue, &wrapper); err == nil && len(wrapper.Records) > 0 {
		return wrapper.Records, nil
	}

	// Try direct array format which sometimes happens in datasets
	var events []RawCloudTrailEvent
	if err := json.Unmarshal(byteValue, &events); err == nil {
		return events, nil
	}

	return nil, fmt.Errorf("invalid json format")
}
