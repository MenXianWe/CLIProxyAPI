package auth

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestAuthTokenThresholdExceeded(t *testing.T) {
	originalLookup := authTokenUsageLookup
	t.Cleanup(func() {
		authTokenUsageLookup = originalLookup
	})

	auth := &Auth{
		ID:    "auth-1",
		Index: "idx-1",
		Metadata: map[string]any{
			"token_threshold": int64(100),
		},
	}
	authTokenUsageLookup = func(authID, authIndex string) int64 {
		return 99
	}
	if authTokenThresholdExceeded(auth) {
		t.Fatalf("expected threshold to be not exceeded when usage < limit")
	}

	authTokenUsageLookup = func(authID, authIndex string) int64 {
		return 100
	}
	if !authTokenThresholdExceeded(auth) {
		t.Fatalf("expected threshold to be exceeded when usage == limit")
	}
}

func TestGetAvailableAuths_AllThresholdExceeded(t *testing.T) {
	originalLookup := authTokenUsageLookup
	t.Cleanup(func() {
		authTokenUsageLookup = originalLookup
	})
	authTokenUsageLookup = func(authID, authIndex string) int64 {
		return 1000
	}

	auths := []*Auth{
		{
			ID:       "auth-a",
			Provider: "gemini",
			Metadata: map[string]any{"token_threshold": int64(100)},
		},
		{
			ID:       "auth-b",
			Provider: "gemini",
			Metadata: map[string]any{"token_threshold": int64(200)},
		},
	}

	_, err := getAvailableAuths(auths, "gemini", "gemini-2.5-pro", time.Now())
	if err == nil {
		t.Fatalf("expected error when all auths exceed token threshold")
	}
	var authErr *Error
	if !errors.As(err, &authErr) {
		t.Fatalf("expected *Error, got %T (%v)", err, err)
	}
	if authErr.Code != "auth_token_threshold_exceeded" {
		t.Fatalf("error code = %q, want %q", authErr.Code, "auth_token_threshold_exceeded")
	}
	if authErr.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("http status = %d, want %d", authErr.HTTPStatus, http.StatusTooManyRequests)
	}
}

