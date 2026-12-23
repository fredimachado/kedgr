package deploy

import (
	"bytes"

	"kedgr/internal/redact"
)

// secretMatcher writes "[redacted]" for each secret and repairs invalid UTF-8.
type secretMatcher struct {
	*redact.Matcher
}

func newSecretMatcher(secrets [][]byte) *secretMatcher {
	return &secretMatcher{redact.New(secrets)}
}

func (m *secretMatcher) redactAll(data []byte) string {
	return string(bytes.ToValidUTF8(m.Replace(data, "[redacted]"), []byte("?")))
}

func (m *secretMatcher) redactOutput(data []byte) string {
	out := m.Replace(data, "[redacted]")
	if len(out) > 65536 {
		out = out[:65536]
	}
	return string(bytes.ToValidUTF8(out, []byte("?")))
}
