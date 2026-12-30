package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func startMockNATSServer(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = fmt.Fprint(conn, "INFO {\"server_name\":\"mock-nats\",\"version\":\"2.10.22\",\"jetstream\":true}\r\n")
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimSpace(line)
					switch {
					case strings.HasPrefix(line, "CONNECT "):
						var cfg struct {
							User string `json:"user"`
							Pass string `json:"pass"`
						}
						_ = json.Unmarshal([]byte(strings.TrimPrefix(line, "CONNECT ")), &cfg)
						if cfg.User != wantUser || cfg.Pass != wantPass {
							_, _ = fmt.Fprint(conn, "-ERR 'Authorization Violation'\r\n")
							return
						}
						_, _ = fmt.Fprint(conn, "+OK\r\n")
					case line == "PING":
						_, _ = fmt.Fprint(conn, "PONG\r\n")
					case strings.HasPrefix(line, "PUB "):
						_, _ = br.ReadString('\n')
						_, _ = fmt.Fprint(conn, "+OK\r\n")
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestPubSubSuiteEndToEndWithMocks(t *testing.T) {
	natsAddr, stopNATS := startMockNATSServer(t, "nats_user1", "ntok_secret1")
	defer stopNATS()

	var mu sync.Mutex
	var storedPayload string
	var storedID string
	acked := false

	mockGW := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/publish"):
			var req struct {
				Payload json.RawMessage `json:"payload"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			storedID = "msg-mock-001"
			storedPayload = string(req.Payload)
			acked = false
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "message": map[string]any{"id": "msg-mock-001", "sequence": 1}})
		case strings.HasSuffix(r.URL.Path, "/pull"):
			mu.Lock()
			var list []map[string]any
			if !acked && storedID != "" {
				list = append(list, map[string]any{"id": storedID, "payload": storedPayload})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "messages": list})
		case strings.HasSuffix(r.URL.Path, "/nack"):
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case strings.HasSuffix(r.URL.Path, "/ack"):
			mu.Lock()
			acked = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		}
	}))
	defer mockGW.Close()

	mockPublic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"blocked external"}`, http.StatusForbidden)
	}))
	defer mockPublic.Close()

	app := &App{
		natsAddr:       natsAddr,
		natsUser:       "nats_user1",
		natsPassword:   "ntok_secret1",
		internalURL:    mockGW.URL,
		topicID:        "top-1",
		topicName:      "pedidos.criados",
		publishToken:   "pstok_1",
		subID:          "sub-1",
		subToken:       "pssub_1",
		publicPanelURL: mockPublic.URL,
		httpClient:     http.DefaultClient,
	}
	srv := httptest.NewServer(app.routes())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/test?format=json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 PASS, got %d", resp.StatusCode)
	}
	var report TestReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if report.Status != "PASS" || report.Failed != 0 || report.Passed != 6 {
		t.Fatalf("expected 6 passed tests, got %+v", report)
	}
}

func TestAccessKeyProtection(t *testing.T) {
	app := &App{testAccessKey: "chave-secreta-123"}
	h := app.routes()

	reqDenied := httptest.NewRequest(http.MethodGet, "/test?format=json", nil)
	recDenied := httptest.NewRecorder()
	h.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when key is missing, got %d", recDenied.Code)
	}

	reqWrong := httptest.NewRequest(http.MethodGet, "/test?key=errada", nil)
	recWrong := httptest.NewRecorder()
	h.ServeHTTP(recWrong, reqWrong)
	if recWrong.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when key is wrong, got %d", recWrong.Code)
	}

	reqHeader := httptest.NewRequest(http.MethodGet, "/test?format=json", nil)
	reqHeader.Header.Set("X-Test-Key", "chave-secreta-123")
	recHeader := httptest.NewRecorder()
	h.ServeHTTP(recHeader, reqHeader)
	if recHeader.Code == http.StatusUnauthorized {
		t.Fatalf("expected request with valid X-Test-Key not to return 401")
	}
}
