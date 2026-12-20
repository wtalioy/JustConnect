package auth

import (
	"context"
	"errors"
	"net/url"
)

var ErrSessionInvalid = errors.New("aTrust session is invalid; reauthentication required")

// Snapshot must be taken after the last HTTP response, which may replace sid.
func (s *Session) Snapshot() (LoginResult, error) {
	jar := s.client.Jar.Cookies(&url.URL{Host: s.baseHost, Scheme: "https"})
	result := LoginResult{Cookies: make([]Cookie, 0, len(jar))}
	for _, cookie := range jar {
		if cookie.Name == "sid" {
			result.SID = cookie.Value
		}
		result.Cookies = append(result.Cookies, Cookie{
			Host: s.baseHost, Scheme: "https", Name: cookie.Name, Value: cookie.Value,
		})
	}
	if result.SID == "" {
		return LoginResult{}, &gatewayFailure{summary: "missing session cookie", cause: ErrSessionInvalid}
	}
	return result, nil
}

// Refresh maintains an existing session; it never starts an interactive login.
// Calls on the same Session must be serialized with login and other requests.
func (s *Session) Refresh(ctx context.Context) (LoginResult, error) {
	if _, _, err := s.authConfigContext(ctx, false, false, true); err != nil {
		return LoginResult{}, err
	}
	return s.Snapshot()
}
