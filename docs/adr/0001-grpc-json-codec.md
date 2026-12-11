# ADR 0001: Agent ↔ server protocol is gRPC with a JSON codec over the shared contracts

Status: accepted

## Context

`fswatch-agent` and `fswatch-server` must exchange events, status, policies and
acknowledgements over a long-lived, bidirectional, authenticated channel. The data model
already lives in `modules/contracts` (`Event`, `MonitoringProfile`, `AlertRuleConfig`, ...),
and the platform plan forbids a second, divergent model.

Protobuf would require `.proto` mirrors of every contracts type plus code generation and
conversion layers that drift from the Go types the agent, UI and alert engine already use.

## Decision

* Transport: gRPC (HTTP/2, flow control, keepalive, deadlines, status codes) with TLS 1.3
  and mutual TLS (ADR 0005 covers identity).
* Service `fswatch.agent.v1.AgentService` is declared by hand as a `grpc.ServiceDesc` in
  `modules/agentsync/wire`: unary `Enroll`, unary `Renew`, bidirectional stream `Connect`.
* Messages are the `contracts` Go types, encoded with a registered `encoding.Codec`
  named `fswatch-json` (standard `encoding/json`). Server and client force this codec;
  gRPC's 16 MiB message cap is set explicitly and agents split batches below 8 MiB.
* Every stream frame is a `contracts.MessageEnvelope` carrying `protocol_version`.
  `contracts.ValidateEnvelope` enforces the supported version range and that exactly the
  payload matching `type` is present. Unknown JSON fields are ignored, so additive changes
  stay compatible; breaking changes bump `ProtocolVersion`.

## Consequences

* One data model end to end; no generated code.
* JSON is larger and slower than protobuf. Acceptable at the batch sizes used (≤2000
  events per batch, one batch in flight per agent); revisit with measurements if the
  server becomes CPU-bound on decoding.
* Non-Go clients would need to speak gRPC with a custom content-subtype
  (`application/grpc+fswatch-json`). None are planned.
