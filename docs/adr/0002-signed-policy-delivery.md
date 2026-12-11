# ADR 0002: Central policies are delivered as Ed25519-signed exact payload bytes

Status: accepted

## Context

Policies change what a privileged agent monitors. mTLS authenticates the channel, but a
policy must also be verifiable on its own: it is persisted, retried and may in future travel
through other components. Canonical-JSON signing schemes are fragile across encoders.

## Decision

* The server holds an Ed25519 policy-signing key (`policy-signing.key`, separate from the CA).
  Agents receive the public key and its key id at enrollment and pin it.
* The server serialises a `contracts.PolicyDelivery` (policy, target agent, target org,
  delivery id, issue time) once and signs `"fswatch-policy-delivery-v1\x00" || payload`.
  The `SignedPolicy` carries the exact payload bytes, key id and signature.
* The agent verifies the signature over the received bytes **before** decoding, then checks
  that the target agent and organization are its own, that the version is not older than the
  applied one, and that required platform capabilities exist. No re-serialisation is involved.
* Only one operation is accepted from the server: "apply this monitoring policy". The agent
  never executes commands received from the server.
* The policy is applied through the existing configuration path (SQLite revision + IPC
  `ApplyRevision`). The service re-validates profiles and paths; on failure the configuration
  manager restores the previously active revision. The agent reports `APPLIED` or `FAILED`
  with its last-known-good policy, and the server records DESIRED / DELIVERED / APPLIED /
  LAST_KNOWN_GOOD per agent.

## Consequences

* A tampered payload, a foreign key, or a delivery for another agent/org is rejected and the
  last-known-good policy stays active (covered by `agentsync` unit tests).
* Key rotation is not implemented: rotating the signing key currently requires agents to
  re-enroll. A rotation protocol (signed key-rollover message) is future work.
