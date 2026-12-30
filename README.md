<div align="center">

# 📡 hospeda-test-pubsub

**Validador End-to-End do Serviço Pub/Sub (NATS + JetStream) na [Hospeda App Soluções](https://host.hospeda.app)**

[![Go 1.24](https://img.shields.io/badge/Go-1.24%20Stdlib-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev)
[![Docker Alpine](https://img.shields.io/badge/Docker-Alpine%20~12MB-2496ED?style=for-the-badge&logo=docker&logoColor=white)](./Dockerfile)
[![Rota Pública](https://img.shields.io/badge/Rota%20P%C3%BAblica-GET%20%2Ftest-b9ef55?style=for-the-badge&logoColor=071b33)](#endpoints-públicos)
[![Hospeda App](https://img.shields.io/badge/Hospeda%20App-Documenta%C3%A7%C3%A3o-071b33?style=for-the-badge)](https://host.hospeda.app/docs)

</div>

---

Projeto de teste oficial em **Go 1.24 (stdlib puro, zero dependências externas)** para validar o funcionamento completo do serviço **Pub/Sub (NATS + JetStream)** na **Hospeda App Soluções**, cobrindo conexão TCP nativa (`nats://pubsub:4222`), Gateway HTTP Interno (`http://pubsub-http:4223`), bloqueio externo (`403`) e receptor Push HMAC.

## O que a rota pública `GET /test` valida
1. **DNS & Conectividade TCP (`pubsub:4222` e `pubsub-http:4223`):** confirma resolução de ambos os hostnames internos e abertura de socket TCP.
2. **Handshake & Autenticação NATS TCP na Account Isolada:** conecta em `pubsub:4222`, lê `INFO`, autentica com `NATS_USER`/`NATS_PASSWORD` (`CONNECT` + `PING`/`PONG`), publica uma mensagem TCP direta e confirma que credenciais inválidas são rejeitadas com `-ERR`.
3. **Segurança — Bloqueio de Acesso Externo (`403 Forbidden`):** confirma que `POST https://host.hospeda.app/hooks/pubsub/topics/<TOPIC_ID>/publish` retorna `403`.
4. **Gateway HTTP Interno — `Publish`:** envia mensagem JSON durável com `runId` único e exibe ID/sequência gravados.
5. **Gateway HTTP Interno — `Pull`, `Nack` e `Ack`:** consome a mensagem da subscription, testa `nack` (reentrega) e `ack` (confirmação definitiva).
6. **Receptor Push Webhook (`POST /webhook/push`):** registra entregas Push recebidas e valida assinatura `X-PubSub-Signature` (HMAC-SHA256).

## Variáveis de Ambiente na Hospeda App
| Variável | Obrigatória | Exemplo |
| --- | --- | --- |
| `NATS_ADDR` | Não | `pubsub:4222` |
| `NATS_USER` | Recomendado | `nats_...` |
| `NATS_PASSWORD` | Recomendado | `ntok_...` |
| `PUBSUB_INTERNAL_URL` | Não | `http://pubsub-http:4223` |
| `PUBSUB_TOPIC_ID` | **Sim** | `top-...` |
| `PUBSUB_TOPIC_NAME` | Não | `pedidos.criados` |
| `PUBSUB_PUBLISH_TOKEN` | **Sim** | `pstok_...` |
| `PUBSUB_SUB_ID` | Recomendado | `sub-...` |
| `PUBSUB_SUB_TOKEN` | Recomendado | `pssub_...` |
| `PUBSUB_PUSH_SECRET` | Opcional | segredo HMAC da subscription Push |
| `TEST_ACCESS_KEY` | Opcional | chave para proteger `/test` (`?key=...` ou header `X-Test-Key`) |

## Endpoints Públicos
- `GET /test` — Dashboard visual completo com status, dados criados e erros detalhados.
- `GET /test?format=json` — Relatório JSON estruturado (`200` PASS / `500` FAIL).
- `POST /webhook/push` — Receptor de entregas Push Webhook com validação HMAC-SHA256.
- `GET /health` — Healthcheck do container.

---

### Suíte Oficial de Validadores Hospeda App
[`⏱️ Task`](https://github.com/hospedaapp/hospeda-test-task) · [`📡 Pub/Sub`](https://github.com/hospedaapp/hospeda-test-pubsub) · [`🔔 SNS`](https://github.com/hospedaapp/hospeda-test-sns) · [`🪣 Storage S3`](https://github.com/hospedaapp/hospeda-test-storage-s3)
