package state

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"kedgr/internal/reason"
	"kedgr/internal/strictjson"
)

const (
	reasonMetadataVersion  = 1
	maxReasonMetadataBytes = 16384
)

type reasonMetadata struct {
	Version      int         `json:"version"`
	CategoryCode reason.Code `json:"category_code"`
	ReasonCode   reason.Code `json:"reason_code"`
	Advice       string      `json:"advice,omitempty"`
}

// rawReasonMetadata distinguishes missing/null required fields and null/empty advice
// after strictjson enforces exact-case keys, no duplicates and no unknown members.
type rawReasonMetadata struct {
	Version      *int            `json:"version"`
	CategoryCode *reason.Code    `json:"category_code"`
	ReasonCode   *reason.Code    `json:"reason_code"`
	Advice       json.RawMessage `json:"advice,omitempty"`
}

func encodeOperationReason(r reason.Record) ([]byte, error) {
	if r.IsZero() {
		return nil, nil
	}
	r = reason.RecordOf(r.Category(), r.Reason())
	meta := reasonMetadata{
		Version:      reasonMetadataVersion,
		CategoryCode: r.Category().Code(),
		ReasonCode:   r.Reason().Code(),
		Advice:       r.Reason().Advice(),
	}
	if _, err := reason.Restore(meta.CategoryCode, meta.ReasonCode, r.Category().Text(), r.Reason().Text(), meta.Advice); err != nil {
		return nil, fmt.Errorf("invalid operation reason record: %w", err)
	}
	data, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxReasonMetadataBytes {
		return nil, errors.New("operation reason metadata exceeds storage limit")
	}
	return data, nil
}

func decodeOperationReason(data []byte, category, text string) (reason.Record, error) {
	if len(data) == 0 || len(data) > maxReasonMetadataBytes {
		return reason.Record{}, errors.New("invalid operation reason metadata size")
	}
	var raw rawReasonMetadata
	if err := strictjson.Unmarshal(data, &raw); err != nil {
		return reason.Record{}, err
	}
	if raw.Version == nil || *raw.Version != reasonMetadataVersion {
		return reason.Record{}, errors.New("unsupported operation reason metadata version")
	}
	if raw.CategoryCode == nil || raw.ReasonCode == nil {
		return reason.Record{}, errors.New("missing required reason metadata code")
	}
	var advice string
	if len(raw.Advice) > 0 {
		trimmed := bytes.TrimSpace(raw.Advice)
		if len(trimmed) == 0 || trimmed[0] != '"' {
			return reason.Record{}, errors.New("invalid advice value")
		}
		if err := json.Unmarshal(trimmed, &advice); err != nil {
			return reason.Record{}, err
		}
		if advice == "" {
			return reason.Record{}, errors.New("empty advice value")
		}
	}
	return reason.Restore(*raw.CategoryCode, *raw.ReasonCode, category, text, advice)
}
