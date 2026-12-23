package auth

import (
	"fmt"
	"net/url"

	"github.com/wtalioy/JustConnect/corelib/client/authchallenge"
)

func (s *Session) completeCustomSMS() (authStep, error) {
	if err := s.sendCustomSMS(); err != nil {
		return authStep{}, err
	}

	challenge := authchallenge.CodeChallenge{
		Kind:                 authchallenge.CodeSMS,
		CanSkipSecondaryAuth: true,
	}
	response, err := s.challengeHandler.HandleCodeChallenge(challenge)
	if err != nil {
		return authStep{}, fmt.Errorf("complete custom SMS challenge: %w", err)
	}
	return s.customSMSCheckCode(response.Code, response.SkipSecondaryAuth)
}

func (s *Session) sendCustomSMS() error {

	payload := struct {
		IsPrevEffect string `json:"isPrevEffect"`
		TaskID       string `json:"taskId"`
	}{
		IsPrevEffect: "0",
		TaskID:       "",
	}
	req, err := s.newJSONPost("/passport/v1/auth/customSms", url.Values{"action": {"sendcustomsms"}}, payload)
	if err != nil {
		return err
	}
	var result struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Tips string `json:"tips"`
		} `json:"data"`
	}
	if err := s.readJSON(req, "sendCustomSMS", &result); err != nil {
		return err
	}
	if result.Code != 0 {
		return gatewayCode("sendCustomSMS", result.Code, result.Message, nil)
	}

	return nil
}

func (s *Session) customSMSCheckCode(code string, skipSecondaryAuth bool) (authStep, error) {

	skipSecondaryAuthStr := "0"
	if skipSecondaryAuth {
		skipSecondaryAuthStr = "1"
	}

	payload := struct {
		IsPrevEffect      bool   `json:"isPrevEffect"`
		CustomCode        string `json:"customCode"`
		SkipSecondaryAuth string `json:"skipSecondaryAuth"`
		TaskID            string `json:"taskId"`
	}{
		IsPrevEffect:      false,
		CustomCode:        code,
		SkipSecondaryAuth: skipSecondaryAuthStr,
		TaskID:            "",
	}
	req, err := s.newJSONPost("/passport/v1/auth/customSms", url.Values{"action": {"checkcustomcode"}}, payload)
	if err != nil {
		return authStep{}, err
	}
	return s.readNextStep(req, "customSMSCheckCode")
}
