package auth

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

type blockingRoundTripper struct{}

func (blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()
	return nil, req.Context().Err()
}

func TestNewSessionContextCancelsRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	session := NewSessionContext(ctx, "vpn.example", nil)
	session.client.Transport = blockingRoundTripper{}
	req, err := http.NewRequest(http.MethodGet, "https://example.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := session.request(req)
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("request did not observe session cancellation")
	}
}

func TestCancellationInterruptsResponseBody(t *testing.T) {
	for _, source := range []string{"request", "session"} {
		t.Run(source, func(t *testing.T) {
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-release
			}))
			defer server.Close()
			defer close(release)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			sessionCtx, requestCtx := context.Background(), context.Background()
			if source == "request" {
				requestCtx = ctx
			} else {
				sessionCtx = ctx
			}
			session := NewSessionContext(sessionCtx, strings.TrimPrefix(server.URL, "https://"), server.Client().Transport.(*http.Transport).TLSClientConfig)
			defer session.client.CloseIdleConnections()
			req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			response, err := session.request(req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			done := make(chan error, 1)
			go func() { _, err := io.ReadAll(response.Body); done <- err }()
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("body error = %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("response body did not cancel")
			}
		})
	}
}

func TestAuthenticationResponseBodyIsBoundedAfterDecompression(t *testing.T) {
	const limit = 8 << 20
	for _, compressed := range []bool{false, true} {
		for _, size := range []int{limit, limit + 1} {
			t.Run(fmt.Sprintf("gzip=%t/size=%d", compressed, size), func(t *testing.T) {
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					payload := strings.Repeat("x", size)
					if compressed {
						w.Header().Set("Content-Encoding", "gzip")
						writer := gzip.NewWriter(w)
						io.WriteString(writer, payload)
						writer.Close()
					} else {
						io.WriteString(w, payload)
					}
				}))
				defer server.Close()
				session := newTLSTestSession(server)
				defer session.Close()
				data, err := session.ClientResource()
				if size == limit {
					if err != nil || len(data) != size {
						t.Fatalf("valid boundary rejected: %d, %v", len(data), err)
					}
					return
				}
				var oversized *http.MaxBytesError
				if !errors.As(err, &oversized) || len(data) != limit {
					t.Fatalf("unbounded auth body: bytes=%d, error=%v", len(data), err)
				}
			})
		}
	}
}

func TestAuthenticationActionsRejectTruncatedAndFailedResponses(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]func(*Session) error{
		"server manifest": func(s *Session) error { _, err := s.ServerVersionInfo(); return err },
		"authConfig":      func(s *Session) error { _, _, err := s.authConfig(false, true); return err },
		"anti-MITM request": func(s *Session) error {
			return s.performAntiMITMRequestContext(context.Background(), antiMITMAttackData{}, "")
		},
		"password authentication": func(s *Session) error { _, err := s.pswImpl("user", "password", "domain", ""); return err },
		"sendSms":                 func(s *Session) error { _, err := s.sendSms("123", "domain", ""); return err },
		"SMS authentication":      func(s *Session) error { _, err := s.smsCheckCodeImpl("123456", "123", "domain", ""); return err },
		"reportEnv":               (*Session).reportEnv,
		"authCheck":               func(s *Session) error { _, err := s.authCheck(); return err },
		"phoneNumber":             func(s *Session) error { _, err := s.phoneNumber("id"); return err },
		"authSms":                 func(s *Session) error { return s.authSms(authStep{SMSMode: smsWithoutAuthID}) },
		"smsCheckCode": func(s *Session) error {
			_, err := s.secondarySMSCheckCodeImpl(authStep{SMSMode: smsWithoutAuthID}, "123456", false)
			return err
		},
		"onlineInfo":         func(s *Session) error { _, err := s.onlineInfo(); return err },
		"clientResource":     func(s *Session) error { _, err := s.ClientResource(); return err },
		"sendCustomSMS":      (*Session).sendCustomSMS,
		"customSMSCheckCode": func(s *Session) error { _, err := s.customSMSCheckCode("123456", false); return err },
		"enhanced authentication": func(s *Session) error {
			_, err := s.requestAuthStep("GET", authStep{Service: "auth/test"}, nil)
			return err
		},
		"token authentication": func(s *Session) error { _, err := s.submitToken(nil); return err },
		"accessCheck":          func(s *Session) error { _, err := s.accessCheck(); return err },
		"checkCode":            func(s *Session) error { _, err := s.checkCode(); return err },
	}
	const payload = `{"code":0,"data":{"username":"student","phoneNumber":["123"],"ticket":"new-ticket"}}`
	for _, status := range []int{http.StatusOK, http.StatusServiceUnavailable} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if status == http.StatusOK {
					w.Header().Set("Content-Length", strconv.Itoa(len(payload)+1))
				}
				w.WriteHeader(status)
				io.WriteString(w, payload)
			}))
			defer server.Close()
			for name, action := range actions {
				t.Run(name, func(t *testing.T) {
					session := newTLSTestSession(server)
					defer session.Close()
					session.ticket = "existing-ticket"
					session.pubKey, session.pubKeyExp = key.N.Text(16), strconv.Itoa(key.E)
					err := action(session)
					if status == http.StatusServiceUnavailable {
						if got := GatewayDiagnostic(err); got != name+" HTTP status 503" {
							t.Fatalf("unexpected gateway diagnosis %q", got)
						}
					} else if !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Fatalf("truncated response accepted or hidden: %v", err)
					}
					if session.ticket != "existing-ticket" {
						t.Fatal("incomplete response changed the authentication ticket")
					}
				})
			}
		})
	}
}
