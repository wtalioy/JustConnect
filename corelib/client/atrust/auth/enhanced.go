package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/wtalioy/JustConnect/corelib/client/authchallenge"
)

var enhancedAuthServices = map[string]struct{}{
	"auth/preEnhancedAuth": {},
	"auth/enhancedConfirm": {},
	"auth/enhancedDone":    {},
}

func (s *Session) completeEnhancedAuth(step authStep) (authStep, error) {
	if _, ok := enhancedAuthServices[step.Service]; !ok {
		return authStep{}, fmt.Errorf("%w: enhanced service %s", authchallenge.ErrUnsupported, step.Service)
	}
	return s.requestAuthStep(http.MethodGet, step, nil)
}

func (s *Session) bindAuthDevice(step authStep) (authStep, error) {
	if err := s.ctx.Err(); err != nil {
		return authStep{}, err
	}
	if s.challengeHandler == nil {
		return authStep{}, authchallenge.ErrUnsupported
	}
	confirmed, err := s.challengeHandler.HandleTrustedDevice()
	if err != nil {
		return authStep{}, err
	}
	if err := s.ctx.Err(); err != nil {
		return authStep{}, err
	}
	if !confirmed {
		return authStep{}, context.Canceled
	}
	payload := map[string]string{"deviceId": s.deviceID}
	if step.AuthID != "" {
		payload["authId"] = step.AuthID
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return authStep{}, err
	}
	return s.requestAuthStep(http.MethodPost, step, body)
}

func (s *Session) requestAuthStep(method string, step authStep, body []byte) (authStep, error) {
	path := "/passport/v1/" + step.Service

	params := WithSharedParams(nil)
	if step.AuthID != "" {
		params.Set("authId", step.AuthID)
	}

	var requestBody io.Reader
	if body != nil {
		requestBody = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, s.baseURL+path+"?"+params.Encode(), requestBody)
	if err != nil {
		return authStep{}, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("x-csrf-token", s.csrfToken)
	req.Header.Set("x-sdp-env", s.env)
	req.Header.Set("x-sdp-traceid", s.randSdpId())
	if body != nil {
		req.Header.Set("Content-Type", "application/json;charset=utf-8")
	}

	resp, err := s.request(req)
	if err != nil {
		return authStep{}, err
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return authStep{}, err
	}

	var result tokenResponse
	if err := json.Unmarshal(responseBody, &result); err != nil {
		return authStep{}, err
	}
	if result.Code != 0 {
		return authStep{}, fmt.Errorf("%w: %s failed with code %d: %s", ErrSignInRejected, step.Service, result.Code, result.Message)
	}
	return authStepFromData(result.Data), nil
}
