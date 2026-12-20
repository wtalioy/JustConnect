package auth

import (
	"errors"
	"fmt"
)

// An explicit negative gateway response says nothing about which input was wrong.
var ErrSignInRejected = errors.New("gateway did not accept a sign-in step")

var ErrAuthMethodChanged = errors.New("authentication identity is stale or ambiguous")
var ErrCredentialsRequired = errors.New("password credentials are required")

type gatewayFailure struct {
	summary string
	message string
	cause   error
}

func (e *gatewayFailure) Unwrap() error { return e.cause }

func (e *gatewayFailure) Error() string {
	text := e.summary
	if e.message != "" {
		text += ": " + e.message
	}
	if e.cause != nil {
		text = e.cause.Error() + ": " + text
	}
	return text
}

func gatewayCode(step string, code int, message string, cause error) error {
	return &gatewayFailure{fmt.Sprintf("%s failed with code %d", step, code), message, cause}
}

// TunnelAuthError keeps numeric replies without retaining the gateway's message.
func TunnelAuthError(code int) error {
	if code == 0 {
		return nil
	}
	return gatewayCode("tunnel authentication", code, "", sessionCause(code))
}

func sessionCause(code int) error {
	if code == 10000004 || code == 75500002 {
		return ErrSessionInvalid
	}
	return nil
}

func gatewayHTTP(step string, status int, cause error) error {
	return &gatewayFailure{summary: fmt.Sprintf("%s HTTP status %d", step, status), cause: cause}
}

// GatewayDiagnostic exposes only a local operation name and a numeric response code.
func GatewayDiagnostic(err error) string {
	var failure *gatewayFailure
	if errors.As(err, &failure) {
		return failure.summary
	}
	return ""
}
