package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type TestResult struct {
	Name       string         `json:"name"`
	Status     string         `json:"status"` // PASS, FAIL, SKIP
	DurationMs int64          `json:"durationMs"`
	Summary    string         `json:"summary"`
	Created    map[string]any `json:"created,omitempty"`
	Error      string         `json:"error,omitempty"`
	Hint       string         `json:"hint,omitempty"`
}

type TestReport struct {
	Service    string         `json:"service"`
	RunID      string         `json:"runId"`
	Status     string         `json:"status"`
	Hostname   string         `json:"hostname"`
	ExecutedAt string         `json:"executedAt"`
	DurationMs int64          `json:"durationMs"`
	Passed     int            `json:"passed"`
	Failed     int            `json:"failed"`
	Skipped    int            `json:"skipped"`
	Config     map[string]any `json:"config"`
	Created    map[string]any `json:"created"`
	Tests      []TestResult   `json:"tests"`
}

type ReceivedPush struct {
	ReceivedAt     time.Time         `json:"receivedAt"`
	Signature      string            `json:"signature,omitempty"`
	SignatureValid *bool             `json:"signatureValid,omitempty"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
}

type App struct {
	natsAddr       string
	natsUser       string
	natsPassword   string
	internalURL    string
	topicID        string
	topicName      string
	publishToken   string
	subID          string
	subToken       string
	pushSecret     string
	publicPanelURL string
	testAccessKey  string
	httpClient     *http.Client

	mu           sync.Mutex
	receivedPush []ReceivedPush
}

func newAppFromEnv() *App {
	return &App{
		natsAddr:       envOr("NATS_ADDR", "pubsub:4222"),
		natsUser:       strings.TrimSpace(os.Getenv("NATS_USER")),
		natsPassword:   strings.TrimSpace(os.Getenv("NATS_PASSWORD")),
		internalURL:    strings.TrimRight(envOr("PUBSUB_INTERNAL_URL", "http://pubsub-http:4223"), "/"),
		topicID:        strings.TrimSpace(os.Getenv("PUBSUB_TOPIC_ID")),
		topicName:      envOr("PUBSUB_TOPIC_NAME", "pedidos.criados"),
		publishToken:   strings.TrimSpace(os.Getenv("PUBSUB_PUBLISH_TOKEN")),
		subID:          strings.TrimSpace(os.Getenv("PUBSUB_SUB_ID")),
		subToken:       strings.TrimSpace(os.Getenv("PUBSUB_SUB_TOKEN")),
		pushSecret:     strings.TrimSpace(os.Getenv("PUBSUB_PUSH_SECRET")),
		publicPanelURL: strings.TrimRight(envOr("PUBLIC_PANEL_URL", "https://host.hospeda.app"), "/"),
		testAccessKey:  strings.TrimSpace(os.Getenv("TEST_ACCESS_KEY")),
		httpClient:     &http.Client{Timeout: 12 * time.Second},
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(não configurado)"
	}
	if len(s) <= 8 {
		return "********"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

func verifyHMACSHA256(secret string, body []byte, sig string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(strings.TrimSpace(sig)))
}

// testNATSTCPAuth speaks the native NATS wire protocol over TCP (INFO -> CONNECT -> +OK -> PING/PONG -> PUB)
// with zero external dependencies.
func testNATSTCPAuth(ctx context.Context, addr, user, pass, subject string, payload []byte) (map[string]any, error) {
	conn, err := (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("falha ao abrir socket TCP em %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	br := bufio.NewReader(conn)
	infoLine, err := br.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("falha ao ler frame INFO do NATS: %w", err)
	}
	infoLine = strings.TrimSpace(infoLine)
	if !strings.HasPrefix(infoLine, "INFO ") {
		return nil, fmt.Errorf("resposta inesperada do servidor NATS: %q", infoLine)
	}
	var serverInfo map[string]any
	_ = json.Unmarshal([]byte(strings.TrimPrefix(infoLine, "INFO ")), &serverInfo)

	connectPayload, _ := json.Marshal(map[string]any{
		"verbose":  true,
		"pedantic": false,
		"user":     user,
		"pass":     pass,
		"name":     "hospeda-test-pubsub",
		"lang":     "go",
		"version":  "1.0.0",
		"protocol": 1,
	})
	if _, err := fmt.Fprintf(conn, "CONNECT %s\r\nPING\r\n", string(connectPayload)); err != nil {
		return nil, fmt.Errorf("falha ao enviar CONNECT/PING: %w", err)
	}

	gotPong := false
	for i := 0; i < 4; i++ {
		line, rErr := br.ReadString('\n')
		if rErr != nil {
			return nil, fmt.Errorf("falha ao ler resposta de autenticação NATS: %w", rErr)
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-ERR") {
			return nil, fmt.Errorf("servidor NATS rejeitou autenticação: %s", line)
		}
		if line == "PONG" {
			gotPong = true
			break
		}
	}
	if !gotPong {
		return nil, fmt.Errorf("NATS não respondeu PONG após CONNECT")
	}

	pubOK := false
	if subject != "" && len(payload) > 0 {
		if _, err := fmt.Fprintf(conn, "PUB %s %d\r\n%s\r\nPING\r\n", subject, len(payload), string(payload)); err != nil {
			return nil, fmt.Errorf("falha ao enviar PUB TCP: %w", err)
		}
		for i := 0; i < 4; i++ {
			line, rErr := br.ReadString('\n')
			if rErr != nil {
				return nil, fmt.Errorf("falha ao ler confirmação do PUB TCP: %w", rErr)
			}
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "-ERR") {
				return nil, fmt.Errorf("NATS rejeitou PUB no subject %q: %s", subject, line)
			}
			if line == "PONG" {
				pubOK = true
				break
			}
		}
	}

	return map[string]any{
		"serverVersion": serverInfo["version"],
		"jetstream":     serverInfo["jetstream"],
		"serverName":    serverInfo["server_name"],
		"tcpPingPong":   true,
		"tcpPublished":  pubOK,
		"subject":       subject,
	}, nil
}

func (a *App) handlePushReceiver(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 512<<10))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	hdrs := map[string]string{}
	for _, k := range []string{"X-PubSub-Topic", "X-PubSub-Subscription", "X-PubSub-Message-Id", "X-PubSub-Signature", "Content-Type"} {
		if v := r.Header.Get(k); v != "" {
			hdrs[k] = v
		}
	}
	rec := ReceivedPush{
		ReceivedAt: time.Now().UTC(),
		Signature:  r.Header.Get("X-PubSub-Signature"),
		Headers:    hdrs,
		Body:       string(raw),
	}
	if a.pushSecret != "" {
		ok := verifyHMACSHA256(a.pushSecret, raw, rec.Signature)
		rec.SignatureValid = &ok
	}
	a.mu.Lock()
	a.receivedPush = append([]ReceivedPush{rec}, a.receivedPush...)
	if len(a.receivedPush) > 20 {
		a.receivedPush = a.receivedPush[:20]
	}
	a.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (a *App) runSuite(ctx context.Context) TestReport {
	started := time.Now()
	runID := "pstest-" + randomHex(4)
	hostname, _ := os.Hostname()
	brt := time.FixedZone("BRT", -3*3600)

	report := TestReport{
		Service:    "Pub/Sub · NATS + JetStream Isolado (Hospeda App)",
		RunID:      runID,
		Hostname:   hostname,
		ExecutedAt: started.In(brt).Format("02/01/2006 15:04:05 BRT"),
		Config: map[string]any{
			"NATS_ADDR":            a.natsAddr,
			"NATS_USER":            a.natsUser,
			"NATS_PASSWORD":        maskSecret(a.natsPassword),
			"PUBSUB_INTERNAL_URL":  a.internalURL,
			"PUBSUB_TOPIC_ID":      a.topicID,
			"PUBSUB_TOPIC_NAME":    a.topicName,
			"PUBSUB_PUBLISH_TOKEN": maskSecret(a.publishToken),
			"PUBSUB_SUB_ID":        a.subID,
			"PUBSUB_SUB_TOKEN":     maskSecret(a.subToken),
			"PUBLIC_PANEL_URL":     a.publicPanelURL,
		},
		Created: map[string]any{},
		Tests:   []TestResult{},
	}

	add := func(res TestResult) {
		switch res.Status {
		case "PASS":
			report.Passed++
		case "FAIL":
			report.Failed++
		default:
			report.Skipped++
		}
		report.Tests = append(report.Tests, res)
	}

	// 1. DNS & Conectividade TCP (pubsub:4222 e pubsub-http:4223)
	t1 := time.Now()
	parsedGW, gwErr := url.Parse(a.internalURL)
	if gwErr != nil || parsedGW.Host == "" {
		add(TestResult{
			Name:       "1. DNS & Conectividade Interna (pubsub:4222 e pubsub-http:4223)",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Error:      fmt.Sprintf("PUBSUB_INTERNAL_URL inválida: %q", a.internalURL),
		})
		report.Status = "FAIL"
		report.DurationMs = time.Since(started).Milliseconds()
		return report
	}
	gwHost := parsedGW.Hostname()
	gwPort := parsedGW.Port()
	if gwPort == "" {
		gwPort = "4223"
	}
	gwIPs, _ := net.DefaultResolver.LookupHost(ctx, gwHost)
	gwConn, gwDialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(gwHost, gwPort))
	if gwConn != nil {
		_ = gwConn.Close()
	}
	natsHost, natsPort, _ := net.SplitHostPort(a.natsAddr)
	natsIPs, _ := net.DefaultResolver.LookupHost(ctx, natsHost)
	natsConn, natsDialErr := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", a.natsAddr)
	if natsConn != nil {
		_ = natsConn.Close()
	}
	netInfo := map[string]any{
		"pubsubHttp":     map[string]any{"addr": net.JoinHostPort(gwHost, gwPort), "ips": gwIPs, "ok": gwDialErr == nil},
		"natsTcp":        map[string]any{"addr": net.JoinHostPort(natsHost, natsPort), "ips": natsIPs, "ok": natsDialErr == nil},
	}
	report.Created["network"] = netInfo
	if gwDialErr != nil {
		add(TestResult{
			Name:       "1. DNS & Conectividade Interna (pubsub:4222 e pubsub-http:4223)",
			Status:     "FAIL",
			DurationMs: time.Since(t1).Milliseconds(),
			Created:    netInfo,
			Error:      fmt.Sprintf("Gateway HTTP interno %s inacessível: %v", net.JoinHostPort(gwHost, gwPort), gwDialErr),
			Hint:       "Confirme que o container está rodando na plataforma Hospeda App com o serviço Pub/Sub ativo e recrie-o se necessário.",
		})
	} else {
		add(TestResult{
			Name:       "1. DNS & Conectividade Interna (pubsub:4222 e pubsub-http:4223)",
			Status:     "PASS",
			DurationMs: time.Since(t1).Milliseconds(),
			Summary:    fmt.Sprintf("Gateway HTTP interno acessível (NATS TCP: %v).", natsDialErr == nil),
			Created:    netInfo,
		})
	}

	// 2. Handshake & Autenticação NATS TCP na Account Isolada
	t2 := time.Now()
	if a.natsUser == "" || a.natsPassword == "" {
		add(TestResult{
			Name:       "2. NATS TCP — Autenticação Account Isolada (nats://pubsub:4222)",
			Status:     "SKIP",
			DurationMs: time.Since(t2).Milliseconds(),
			Summary:    "NATS_USER/NATS_PASSWORD não informados; teste TCP nativo pulado.",
		})
	} else if natsDialErr != nil {
		add(TestResult{
			Name:       "2. NATS TCP — Autenticação Account Isolada (nats://pubsub:4222)",
			Status:     "FAIL",
			DurationMs: time.Since(t2).Milliseconds(),
			Error:      fmt.Sprintf("Broker NATS TCP %s inacessível: %v", a.natsAddr, natsDialErr),
			Hint:       "Verifique no console da Hospeda App (Serviços → Pub/Sub) se o serviço está ativo e operacional para sua conta.",
		})
	} else {
		tcpPayload, _ := json.Marshal(map[string]any{"runId": runID, "via": "nats-tcp"})
		info, authErr := testNATSTCPAuth(ctx, a.natsAddr, a.natsUser, a.natsPassword, a.topicName, tcpPayload)
		if authErr != nil {
			add(TestResult{
				Name:       "2. NATS TCP — Autenticação Account Isolada (nats://pubsub:4222)",
				Status:     "FAIL",
				DurationMs: time.Since(t2).Milliseconds(),
				Error:      authErr.Error(),
				Hint:       "Confirme NATS_USER e NATS_PASSWORD em Serviços → Pub/Sub e se o broker recarregou a configuração da sua Account.",
			})
		} else {
			// Verifica também que credencial inválida é rejeitada
			_, badAuthErr := testNATSTCPAuth(ctx, a.natsAddr, a.natsUser, "senha-errada-"+runID, "", nil)
			info["invalidPasswordRejected"] = badAuthErr != nil
			report.Created["natsTCP"] = info
			if badAuthErr == nil {
				add(TestResult{
					Name:       "2. NATS TCP — Autenticação Account Isolada (nats://pubsub:4222)",
					Status:     "FAIL",
					DurationMs: time.Since(t2).Milliseconds(),
					Created:    info,
					Error:      "Servidor NATS aceitou uma senha inválida! Falha crítica de autenticação.",
				})
			} else {
				add(TestResult{
					Name:       "2. NATS TCP — Autenticação Account Isolada (nats://pubsub:4222)",
					Status:     "PASS",
					DurationMs: time.Since(t2).Milliseconds(),
					Summary:    "Handshake INFO/CONNECT/PING/PONG + PUB TCP validados e senha inválida rejeitada.",
					Created:    info,
				})
			}
		}
	}

	// 3. Segurança: Acesso externo em host.hospeda.app/hooks/pubsub/... deve retornar 403
	t3 := time.Now()
	if a.publicPanelURL != "" && a.topicID != "" {
		extURL := a.publicPanelURL + "/hooks/pubsub/topics/" + url.PathEscape(a.topicID) + "/publish"
		reqExt, _ := http.NewRequestWithContext(ctx, http.MethodPost, extURL, strings.NewReader(`{"payload":{"test":"external"}}`))
		reqExt.Header.Set("Authorization", "Bearer "+a.publishToken)
		reqExt.Header.Set("Content-Type", "application/json")
		respExt, errExt := a.httpClient.Do(reqExt)
		if errExt != nil {
			add(TestResult{
				Name:       "3. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
				Status:     "SKIP",
				DurationMs: time.Since(t3).Milliseconds(),
				Summary:    fmt.Sprintf("Não foi possível consultar %s (%v).", extURL, errExt),
			})
		} else {
			rawExt, _ := io.ReadAll(io.LimitReader(respExt.Body, 512))
			_ = respExt.Body.Close()
			if respExt.StatusCode == http.StatusForbidden {
				add(TestResult{
					Name:       "3. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
					Status:     "PASS",
					DurationMs: time.Since(t3).Milliseconds(),
					Summary:    "Acesso externo em /hooks/pubsub/* bloqueado com HTTP 403.",
					Created:    map[string]any{"testedUrl": extURL, "httpStatus": respExt.StatusCode, "response": strings.TrimSpace(string(rawExt))},
				})
			} else {
				add(TestResult{
					Name:       "3. Segurança — Bloqueio de Acesso Externo (403 Forbidden)",
					Status:     "FAIL",
					DurationMs: time.Since(t3).Milliseconds(),
					Error:      fmt.Sprintf("Esperado HTTP 403 no acesso externo, recebido HTTP %d: %s", respExt.StatusCode, strings.TrimSpace(string(rawExt))),
				})
			}
		}
	}

	// 4. Gateway HTTP Interno: Publish
	t4 := time.Now()
	var publishedMsgID string
	if a.topicID == "" || a.publishToken == "" {
		add(TestResult{
			Name:       "4. Gateway HTTP Interno — Publish (/hooks/pubsub/topics/<id>/publish)",
			Status:     "FAIL",
			DurationMs: time.Since(t4).Milliseconds(),
			Error:      "PUBSUB_TOPIC_ID ou PUBSUB_PUBLISH_TOKEN não configurados.",
			Hint:       "Crie um tópico em Serviços → Pub/Sub e copie o ID e o Publish Token para as variáveis do container.",
		})
	} else {
		pubURL := a.internalURL + "/hooks/pubsub/topics/" + url.PathEscape(a.topicID) + "/publish"
		bodyBytes, _ := json.Marshal(map[string]any{
			"subject": a.topicName,
			"payload": map[string]any{
				"runId":     runID,
				"service":   "hospeda-test-pubsub",
				"timestamp": time.Now().UTC().Format(time.RFC3339),
			},
		})
		req4, _ := http.NewRequestWithContext(ctx, http.MethodPost, pubURL, bytes.NewReader(bodyBytes))
		req4.Header.Set("Authorization", "Bearer "+a.publishToken)
		req4.Header.Set("Content-Type", "application/json")
		resp4, err4 := a.httpClient.Do(req4)
		if err4 != nil {
			add(TestResult{
				Name:       "4. Gateway HTTP Interno — Publish (/hooks/pubsub/topics/<id>/publish)",
				Status:     "FAIL",
				DurationMs: time.Since(t4).Milliseconds(),
				Error:      fmt.Sprintf("Falha ao publicar no gateway interno: %v", err4),
			})
		} else {
			raw4, _ := io.ReadAll(io.LimitReader(resp4.Body, 4096))
			_ = resp4.Body.Close()
			var parsed4 struct {
				OK      bool `json:"ok"`
				Message struct {
					ID       string `json:"id"`
					Sequence uint64 `json:"sequence"`
					Subject  string `json:"subject"`
				} `json:"message"`
			}
			_ = json.Unmarshal(raw4, &parsed4)
			created4 := map[string]any{"url": pubURL, "httpStatus": resp4.StatusCode, "messageId": parsed4.Message.ID, "sequence": parsed4.Message.Sequence, "raw": strings.TrimSpace(string(raw4))}
			report.Created["publishedMessage"] = created4
			if resp4.StatusCode >= 200 && resp4.StatusCode < 300 && parsed4.Message.ID != "" {
				publishedMsgID = parsed4.Message.ID
				add(TestResult{
					Name:       "4. Gateway HTTP Interno — Publish (/hooks/pubsub/topics/<id>/publish)",
					Status:     "PASS",
					DurationMs: time.Since(t4).Milliseconds(),
					Summary:    fmt.Sprintf("Mensagem %s gravada com sucesso (seq=%d).", parsed4.Message.ID, parsed4.Message.Sequence),
					Created:    created4,
				})
			} else {
				add(TestResult{
					Name:       "4. Gateway HTTP Interno — Publish (/hooks/pubsub/topics/<id>/publish)",
					Status:     "FAIL",
					DurationMs: time.Since(t4).Milliseconds(),
					Created:    created4,
					Error:      fmt.Sprintf("Publish retornou HTTP %d: %s", resp4.StatusCode, strings.TrimSpace(string(raw4))),
					Hint:       "Confira PUBSUB_TOPIC_ID e PUBSUB_PUBLISH_TOKEN no console Serviços → Pub/Sub.",
				})
			}
		}
	}

	// 5. Gateway HTTP Interno: Pull -> Nack -> Pull -> Ack
	t5 := time.Now()
	if a.subID == "" || a.subToken == "" {
		add(TestResult{
			Name:       "5. Gateway HTTP Interno — Pull, Nack e Ack",
			Status:     "SKIP",
			DurationMs: time.Since(t5).Milliseconds(),
			Summary:    "Configure PUBSUB_SUB_ID e PUBSUB_SUB_TOKEN (subscription Pull vinculada ao tópico) para validar consumo completo.",
		})
	} else {
		pullOnce := func() ([]map[string]any, int, string, error) {
			u := a.internalURL + "/hooks/pubsub/subscriptions/" + url.PathEscape(a.subID) + "/pull"
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(`{"maxMessages":20}`))
			req.Header.Set("Authorization", "Bearer "+a.subToken)
			req.Header.Set("Content-Type", "application/json")
			resp, err := a.httpClient.Do(req)
			if err != nil {
				return nil, 0, "", err
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
			_ = resp.Body.Close()
			var parsed struct {
				Messages []map[string]any `json:"messages"`
			}
			_ = json.Unmarshal(raw, &parsed)
			return parsed.Messages, resp.StatusCode, strings.TrimSpace(string(raw)), nil
		}
		subOp := func(action string, payload map[string]any) (int, string, error) {
			u := a.internalURL + "/hooks/pubsub/subscriptions/" + url.PathEscape(a.subID) + "/" + action
			b, _ := json.Marshal(payload)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
			req.Header.Set("Authorization", "Bearer "+a.subToken)
			req.Header.Set("Content-Type", "application/json")
			resp, err := a.httpClient.Do(req)
			if err != nil {
				return 0, "", err
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			return resp.StatusCode, strings.TrimSpace(string(raw)), nil
		}

		msgs, code, rawPull, pullErr := pullOnce()
		if pullErr != nil || code < 200 || code >= 300 {
			add(TestResult{
				Name:       "5. Gateway HTTP Interno — Pull, Nack e Ack",
				Status:     "FAIL",
				DurationMs: time.Since(t5).Milliseconds(),
				Error:      fmt.Sprintf("Pull falhou (HTTP %d, err=%v): %s", code, pullErr, rawPull),
				Hint:       "Confirme PUBSUB_SUB_ID, PUBSUB_SUB_TOKEN e se a subscription está no modo Pull e estado ACTIVE.",
			})
		} else {
			var found map[string]any
			for _, m := range msgs {
				idStr, _ := m["id"].(string)
				pStr, _ := m["payload"].(string)
				if (publishedMsgID != "" && idStr == publishedMsgID) || strings.Contains(pStr, runID) {
					found = m
					break
				}
			}
			if found == nil {
				add(TestResult{
					Name:       "5. Gateway HTTP Interno — Pull, Nack e Ack",
					Status:     "FAIL",
					DurationMs: time.Since(t5).Milliseconds(),
					Created:    map[string]any{"pulledCount": len(msgs), "expectedRunId": runID, "expectedMsgId": publishedMsgID},
					Error:      fmt.Sprintf("Pull retornou %d mensagem(ns), mas a mensagem %s (runId=%s) não foi encontrada.", len(msgs), publishedMsgID, runID),
					Hint:       "Confirme que PUBSUB_SUB_ID pertence ao mesmo tópico PUBSUB_TOPIC_ID e está no estado ACTIVE.",
				})
			} else {
				msgID, _ := found["id"].(string)
				nackCode, nackBody, nackErr := subOp("nack", map[string]any{"messageId": msgID, "delaySeconds": 0})
				msgs2, pull2Code, _, _ := pullOnce()
				redelivered := false
				for _, m := range msgs2 {
					if idStr, _ := m["id"].(string); idStr == msgID {
						redelivered = true
						break
					}
				}
				ackCode, ackBody, ackErr := subOp("ack", map[string]any{"messageId": msgID})
				flowInfo := map[string]any{
					"messageId":    msgID,
					"nackStatus":   nackCode,
					"nackResponse": nackBody,
					"redelivered":  redelivered,
					"pull2Status":  pull2Code,
					"ackStatus":    ackCode,
					"ackResponse":  ackBody,
				}
				report.Created["pullNackAck"] = flowInfo
				if nackErr != nil || nackCode < 200 || nackCode >= 300 || ackErr != nil || ackCode < 200 || ackCode >= 300 {
					add(TestResult{
						Name:       "5. Gateway HTTP Interno — Pull, Nack e Ack",
						Status:     "FAIL",
						DurationMs: time.Since(t5).Milliseconds(),
						Created:    flowInfo,
						Error:      fmt.Sprintf("Falha no ciclo Nack/Ack (nack=%d/%v, ack=%d/%v).", nackCode, nackErr, ackCode, ackErr),
					})
				} else {
					add(TestResult{
						Name:       "5. Gateway HTTP Interno — Pull, Nack e Ack",
						Status:     "PASS",
						DurationMs: time.Since(t5).Milliseconds(),
						Summary:    fmt.Sprintf("Mensagem %s consumida via Pull, reenfileirada via Nack (reentregue=%v) e confirmada via Ack.", msgID, redelivered),
						Created:    flowInfo,
					})
				}
			}
		}
	}

	// 6. Push Webhook Receptor (histórico recente)
	a.mu.Lock()
	pushCopy := append([]ReceivedPush(nil), a.receivedPush...)
	a.mu.Unlock()
	report.Created["recentPushWebhooks"] = pushCopy
	add(TestResult{
		Name:       "6. Receptor Push Webhook (POST /webhook/push)",
		Status:     "PASS",
		DurationMs: 0,
		Summary:    fmt.Sprintf("Receptor ativo em /webhook/push (%d entrega(s) Push capturada(s) desde a inicialização).", len(pushCopy)),
		Created:    map[string]any{"capturedCount": len(pushCopy), "hmacValidationEnabled": a.pushSecret != ""},
	})

	if report.Failed > 0 {
		report.Status = "FAIL"
	} else {
		report.Status = "PASS"
	}
	report.DurationMs = time.Since(started).Milliseconds()
	return report
}

func (a *App) authorizeTestRequest(w http.ResponseWriter, r *http.Request) bool {
	if a.testAccessKey == "" {
		return true
	}
	provided := strings.TrimSpace(r.URL.Query().Get("key"))
	if provided == "" {
		provided = strings.TrimSpace(r.Header.Get("X-Test-Key"))
	}
	if len(provided) == len(a.testAccessKey) && subtle.ConstantTimeCompare([]byte(provided), []byte(a.testAccessKey)) == 1 {
		return true
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": "Acesso não autorizado. Informe ?key=<TEST_ACCESS_KEY> ou o cabeçalho X-Test-Key.",
	})
	return false
}

func (a *App) handleTest(w http.ResponseWriter, r *http.Request) {
	if !a.authorizeTestRequest(w, r) {
		return
	}
	report := a.runSuite(r.Context())
	if r.URL.Query().Get("format") == "json" || strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		if report.Status != "PASS" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if report.Status != "PASS" {
		w.WriteHeader(http.StatusInternalServerError)
	}
	_ = reportTemplate.Execute(w, report)
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "service": "hospeda-test-pubsub"})
	})
	mux.HandleFunc("/webhook/push", a.handlePushReceiver)
	mux.HandleFunc("/test", a.handleTest)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/test", http.StatusFound)
	})
	return mux
}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"prettyJSON": func(v any) string {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
	},
}).Parse(`<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Service}} — Diagnóstico /test</title>
<style>
  :root{--bg:#071b33;--card:#0d233e;--dark:#041224;--line:#183860;--lime:#b9ef55;--cyan:#56d8ef;--muted:#8fa6be;--red:#f87171;--amber:#fde047}
  *{box-sizing:border-box}
  body{margin:0;padding:24px 16px 48px;background:var(--bg);color:#f0f5fa;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}
  .wrap{max-width:1040px;margin:0 auto}
  .hero{background:linear-gradient(135deg,#0b2341,#051324);border:1px solid var(--line);border-radius:14px;padding:22px 24px;margin-bottom:18px;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
  .eyebrow{font-size:11px;font-weight:800;letter-spacing:1.4px;text-transform:uppercase;color:var(--cyan)}
  h1{margin:4px 0 6px;font-size:22px}
  .meta{font-size:12.5px;color:var(--muted)}
  .actions{display:flex;gap:8px;flex-wrap:wrap}
  .btn{display:inline-flex;align-items:center;gap:6px;padding:9px 14px;border-radius:8px;font-weight:700;font-size:13px;text-decoration:none;border:1px solid var(--line);color:#f0f5fa;background:#0a203b}
  .btn.primary{background:var(--lime);color:#06182c;border-color:var(--lime)}
  .banner{padding:14px 18px;border-radius:12px;margin-bottom:18px;font-weight:700;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px}
  .banner.PASS{background:rgba(185,239,85,.12);border:1px solid rgba(185,239,85,.45);color:var(--lime)}
  .banner.FAIL{background:rgba(248,113,113,.14);border:1px solid rgba(248,113,113,.5);color:#fecaca}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
  .kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
  .kpi small{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted)}
  .kpi strong{font-size:24px;display:block;margin-top:4px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px;margin-bottom:16px}
  .card h2{margin:0 0 12px;font-size:16px;color:#fff}
  .test-item{background:var(--dark);border:1px solid var(--line);border-radius:10px;padding:14px 16px;margin-bottom:10px}
  .test-item.FAIL{border-color:rgba(248,113,113,.55)}
  .test-item.PASS{border-color:rgba(185,239,85,.35)}
  .test-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
  .badge{padding:3px 10px;border-radius:999px;font-size:11px;font-weight:800;letter-spacing:.5px}
  .badge.PASS{background:rgba(185,239,85,.16);color:var(--lime);border:1px solid rgba(185,239,85,.4)}
  .badge.FAIL{background:rgba(248,113,113,.18);color:#fca5a5;border:1px solid rgba(248,113,113,.45)}
  .badge.SKIP{background:rgba(253,224,71,.14);color:var(--amber);border:1px solid rgba(253,224,71,.35)}
  .summary{margin:8px 0 0;font-size:13px;color:#cbd5e1}
  .errbox{margin-top:10px;padding:10px 12px;border-radius:8px;background:rgba(127,29,29,.4);border:1px solid rgba(248,113,113,.45);color:#fecaca;font-size:12.5px}
  .hint{margin-top:6px;color:#fde68a;font-size:12px}
  pre{margin:10px 0 0;padding:10px 12px;border-radius:8px;background:#030d1a;border:1px solid #132c4c;color:#9ec5ee;font-size:12px;overflow:auto;max-height:260px;white-space:pre-wrap;word-break:break-word}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <div class="eyebrow">HOSPEDA APP · VALIDAÇÃO AO VIVO (/test)</div>
      <h1>{{.Service}}</h1>
      <div class="meta">Run ID: <code>{{.RunID}}</code> · Container: <code>{{.Hostname}}</code> · Executado em {{.ExecutedAt}} ({{.DurationMs}} ms)</div>
    </div>
    <div class="actions">
      <a class="btn primary" href="/test">↻ Rodar Testes Novamente</a>
      <a class="btn" href="/test?format=json">📄 Ver JSON</a>
    </div>
  </div>
  <div class="banner {{.Status}}">
    <span>{{if eq .Status "PASS"}}✅ TODOS OS TESTES PASSARAM COM SUCESSO{{else}}❌ FALHAS DETECTADAS — VERIFIQUE AS MENSAGENS DE ERRO ABAIXO{{end}}</span>
    <span>{{.Passed}} passou · {{.Failed}} falhou · {{.Skipped}} pulado</span>
  </div>
  <div class="kpis">
    <div class="kpi"><small>Aprovados</small><strong style="color:var(--lime)">{{.Passed}}</strong></div>
    <div class="kpi"><small>Falhas</small><strong style="color:var(--red)">{{.Failed}}</strong></div>
    <div class="kpi"><small>Pulados</small><strong style="color:var(--amber)">{{.Skipped}}</strong></div>
    <div class="kpi"><small>Tempo Total</small><strong style="color:var(--cyan)">{{.DurationMs}} ms</strong></div>
  </div>
  <div class="card">
    <h2>🧪 Testes Realizados</h2>
    {{range .Tests}}
    <div class="test-item {{.Status}}">
      <div class="test-head">
        <strong>{{.Name}}</strong>
        <div><span class="badge {{.Status}}">{{.Status}}</span> <span class="meta">{{.DurationMs}} ms</span></div>
      </div>
      {{if .Summary}}<p class="summary">{{.Summary}}</p>{{end}}
      {{if .Error}}
      <div class="errbox">
        <strong>Erro:</strong> {{.Error}}
        {{if .Hint}}<div class="hint"><strong>💡 Como corrigir:</strong> {{.Hint}}</div>{{end}}
      </div>
      {{end}}
      {{if .Created}}<pre>{{prettyJSON .Created}}</pre>{{end}}
    </div>
    {{end}}
  </div>
  <div class="card">
    <h2>📦 Informações Criadas &amp; Configuração Ativa</h2>
    <pre>{{prettyJSON .Created}}</pre>
    <pre>{{prettyJSON .Config}}</pre>
  </div>
</div>
</body>
</html>`))

func main() {
	app := newAppFromEnv()
	port := envOr("PORT", "8080")
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("[hospeda-test-pubsub] escutando em :%s (rota pública: /test)", port)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("erro fatal servidor HTTP: %v", err)
	}
}
