package s3api

import "testing"

func TestSTSErrorCodeStringTableCompleteAndInBounds(t *testing.T) {
	for c := ErrSTSNone; c <= ErrSTSLimitExceeded; c++ {
		if got := c.String(); got == "" {
			t.Fatalf("STSErrorCode(%d) String() returned empty string", int(c))
		}
	}
	if got := ErrSTSLimitExceeded.String(); got != "STSLimitExceeded" {
		t.Fatalf("ErrSTSLimitExceeded.String() = %q, want %q", got, "STSLimitExceeded")
	}
}
