# ADR 0005: Organization-scoped tenancy with defence in depth

Status: accepted

## Decision

* Every tenant table carries `org_id`. Event identity is `UNIQUE (org_id, event_id)`.
* **Agents** are bound to exactly one organization at enrollment by a one-time, expiring,
  hashed enrollment token. Their certificate (issued by the server CA from an agent-generated
  CSR) carries `CN=<agent_id>` and a single URI SAN `fswatch://org/<org_id>/agent/<agent_id>`.
  Every RPC re-derives org and agent from the verified certificate and checks the certificate
  serial, agent and organization status in PostgreSQL; `HELLO` must match the certificate.
  Revocation marks the agent and all its certificates revoked, terminates its live session,
  is re-checked every 15 s on open sessions, and revoked agent ids cannot re-enroll.
* **API users** authenticate with hashed bearer tokens bound to one organization and a role
  (ADMIN, ANALYST, VIEWER). The organization always comes from the token, never from the
  request; a body naming another organization is refused with 403, and resources of other
  organizations are reported as not found.
* **PostgreSQL row-level security** (`ENABLE` + `FORCE`) on tenant tables restricts rows to
  `current_setting('fswatch.org_id')`, which the server sets per transaction. Queries without
  an organization context see no tenant rows. RLS is bypassed by superusers and `BYPASSRLS`
  roles, so the server must connect as a dedicated non-superuser owner; health reports
  DEGRADED otherwise.
* NATS subjects include the organization (`fswatch.events.<org>.<agent>`); ids are restricted
  to characters that are safe subject tokens. Agents and browsers never connect to NATS.
* SSE streams are scoped to the caller's organization and replay only its `ui_events`.

## Consequences

* Cross-organization reads/writes are blocked at the API, the service layer and the database
  (covered by the integration test, including raw SQL under another org's context).
* Global tables (`organizations`, `api_tokens`, `enrollment_tokens`, `outbox`,
  `processed_messages`, `dead_letters`) are server-internal and not exposed per tenant.
* Per-organization quotas, rate limits per tenant and organization lifecycle management
  (disable/delete with data retention) are not implemented yet.
