# QUILONS SentryCode — Multi-Consumer Adapter Requirements

**Version:** 0.1  
**Status:** Proposed next-release architecture requirement  
**Date:** 2026-09-30  
**Source baseline:** `quilons-sentrycode` `64c604ae75fe1b70cacd963ef5d2375da91a3810` (`origin/main` exact)  
**Source snapshot:** `SENTRYCODE_LATEST_SOURCE_20260930_114315.zip`  
**Snapshot SHA-256:** `ee03578ed6577012717b4939213d142adf11228fafb8318e9aac83b68cd73420`

## 1. Objective

SentryCode SHALL remain detached from the regulatory/business semantics of its clients while being able to discover configured consumers, determine the technical evidence each consumer requires, execute the necessary SentryCode checks, and deliver only the relevant normalized findings/evidence to each consumer through governed interfaces.

The target model is:

```text
Configured consumers
      │
      ├── CRA adapter ───────► CRA
      ├── Cyber adapter ─────► Cyber
      └── Future adapter ────► Future module
      │
      ▼
Consumer requirements
      │
      ▼
Effective SentryCode scan plan
      │
      ▼
Scan once / normalize once
      │
      ▼
Authoritative findings + evidence
      │
      └── independent adapter filtering/mapping/delivery
```

## 2. Current baseline and gap

The current source already provides reusable, consumer-neutral foundations:

- normalized SentryCode findings and evidence;
- policy-applied findings;
- governed `/v1` read APIs for runs, findings and evidence;
- tenant/project isolation;
- stable IDs, provenance and integrity controls;
- generic HTTP publishing infrastructure;
- PostgreSQL application-state persistence.

The current outbound CRA implementation is intentionally CRA-specific:

- `craReporting` configuration;
- `CraFindingReport`;
- `HttpCraFindingPublisher`;
- required CRA `assessmentId`;
- CRA-specific operation/permission mapping;
- `sentrycode_cra_report_delivery` durable delivery state.

This requirement generalizes that outbound boundary without changing SentryCode's ownership of technical findings/evidence or moving client-domain interpretation into SentryCode.

## 3. Architectural rules

### MCA-001 — Consumer neutrality
SentryCode core SHALL NOT contain CRA, Cyber, Machinery, AI Act, Battery, Automotive or other client-domain interpretation logic.

### MCA-002 — SentryCode authority
SentryCode SHALL remain authoritative for the technical findings, scan results, waiver state, evidence and provenance it produces.

### MCA-003 — Client authority
Each consuming module SHALL remain authoritative for its own interpretation of SentryCode data. For example, CRA determines CRA consequences and Cyber determines security-assurance consequences.

### MCA-004 — No cross-module database access
Consumers SHALL access SentryCode only through versioned governed APIs/events/delivery contracts. No consumer may read or write SentryCode persistence directly.

### MCA-005 — Adapter boundary
All consumer-specific mapping SHALL exist behind a versioned SentryCode consumer-adapter interface. Client-specific identifiers such as CRA `assessmentId` SHALL NOT be fields in the canonical SentryCode finding model.

## 4. Consumer registration and discovery

### MCA-006 — Multiple consumers
SentryCode SHALL support zero, one or many configured consumers concurrently.

Conceptual configuration:

```json
{
  "consumers": [
    {
      "consumerId": "cra",
      "adapter": "cra",
      "enabled": true,
      "endpoint": "...",
      "tokenEnv": "SENTRYCODE_CRA_TOKEN",
      "scanProfile": {
        "requiredScanners": ["dependencies", "sast", "secrets"],
        "severities": ["high", "critical"],
        "findingTypes": []
      },
      "context": {
        "assessmentId": "..."
      }
    },
    {
      "consumerId": "cyber",
      "adapter": "cyber",
      "enabled": true,
      "endpoint": "...",
      "tokenEnv": "SENTRYCODE_CYBER_TOKEN",
      "scanProfile": {
        "requiredScanners": ["dependencies", "sast", "secrets", "provenance"]
      },
      "context": {}
    }
  ]
}
```

The exact persisted schema may differ, but it SHALL remain versioned and module-neutral.

### MCA-007 — Consumer capability declaration
Each enabled adapter SHALL declare the SentryCode technical capabilities it needs, including required scanners/evidence types and delivery filters where applicable.

### MCA-008 — Unknown or unavailable capability
If an enabled consumer requests a scanner/evidence capability that SentryCode does not provide, SentryCode SHALL report the requirement as unavailable and SHALL NOT silently claim successful coverage.

## 5. Effective scan plan

### MCA-009 — Union of requirements
SentryCode SHALL derive an effective scan plan from:

1. the standalone/effective SentryCode policy; and
2. the required scanner/evidence capabilities of all enabled consumers.

The required scanner set SHALL be the union of those requirements. SentryCode SHOULD scan a repository/revision once and reuse the normalized result for all eligible consumers.

### MCA-010 — No consumer-driven semantic interpretation
Consumer profiles may request SentryCode capabilities and filter delivery, but SHALL NOT inject regulatory/business verdict logic into SentryCode scanning.

### MCA-011 — Runtime evidence limitation
This adapter architecture does not itself create runtime-security sensors. If a consumer requests runtime evidence, SentryCode SHALL only advertise/deliver it when an implemented runtime scanner/collector capability exists. Missing runtime capability SHALL be explicit and fail closed.

## 6. Canonical technical finding/evidence envelope

### MCA-012 — Consumer-neutral envelope
SentryCode SHALL expose a versioned consumer-neutral technical finding/evidence envelope derived from existing normalized findings/evidence. It SHOULD contain, as applicable:

- tenant/project identity;
- repository identity;
- source revision/branch;
- scan run ID;
- finding ID/type/scanner/rule/title/description/severity;
- active/waived state and waiver reference;
- evidence IDs and governed evidence resource paths;
- CI/build/provenance context;
- timestamps;
- SentryCode contract/product version.

It SHALL NOT contain consumer-domain conclusions such as CRA article mapping, CRA compliance status, Cyber assurance verdicts or other module-owned decisions.

## 7. Adapter behavior

### MCA-013 — Adapter responsibilities
A consumer adapter SHALL be responsible only for:

1. declaring required SentryCode capabilities;
2. selecting eligible normalized findings/evidence;
3. mapping the canonical SentryCode envelope into the consumer's versioned ingest contract;
4. adding consumer-owned routing/context identifiers;
5. authenticating to that consumer;
6. publishing and processing delivery acknowledgement/status.

### MCA-014 — CRA compatibility adapter
The existing CRA behavior SHALL be migrated behind a CRA adapter without changing proven CRA semantics. The adapter SHALL preserve the existing CRA `assessmentId`, governed operation/permission requirements, technical finding selection and evidence references until CRA introduces a replacement versioned contract.

### MCA-015 — Cyber adapter
A Cyber adapter SHALL be implemented only after the current Cyber ingest/assurance contracts are audited. The adapter SHALL use Cyber's actual governed product/build/assurance identity contract; SentryCode SHALL NOT invent Cyber identifiers or write Cyber persistence directly.

## 8. Durable multi-consumer delivery

### MCA-016 — Generic delivery state
CRA-specific durable delivery persistence SHALL be generalized to consumer-neutral delivery state, conceptually `sentrycode_consumer_delivery`.

Each delivery record SHALL bind at least:

- `consumerId`;
- canonical message/report ID;
- tenant/project;
- run ID;
- finding/evidence identity;
- adapter contract version;
- payload/digest;
- delivery status;
- attempt count;
- response status;
- last/next attempt timestamps;
- error state;
- delivered timestamp.

### MCA-017 — Idempotency
Delivery SHALL be idempotent per consumer and canonical finding/evidence identity. Retrying one consumer SHALL NOT duplicate successful delivery to another.

### MCA-018 — Failure isolation
Failure or unavailability of one consumer SHALL NOT block scan completion, evidence persistence, or delivery to other consumers. Each consumer SHALL maintain independent retry state.

## 9. Security and governance

### MCA-019 — Independent credentials
Each consumer SHALL have independent authentication configuration and secret references. Secrets SHALL NOT be persisted in evidence, delivery payloads, reports or logs.

### MCA-020 — Tenant/project isolation
Every adapter and delivery operation SHALL preserve SentryCode's authoritative tenant/project scope and reject cross-tenant/project delivery or readback.

### MCA-021 — Auditing
Consumer registration, effective scan-plan resolution, enqueue, delivery success, retry/failure and adapter incompatibility SHALL be auditable without logging secret material.

### MCA-022 — Versioning
The consumer-adapter contract, canonical technical envelope and per-consumer mapping SHALL be independently versioned. An incompatible adapter SHALL fail visibly rather than silently dropping or misinterpreting evidence.

## 10. Backward compatibility and migration

### MCA-023 — Existing standalone behavior
SentryCode SHALL continue to operate with zero configured consumers.

### MCA-024 — Existing governed read API
Existing `/v1` governed read APIs SHALL remain available unless replaced by a separately versioned compatible contract.

### MCA-025 — CRA migration safety
Migration from `craReporting` / CRA-specific delivery state SHALL preserve existing proven CRA reporting until the generic adapter path is proven equivalent. No destructive migration SHALL be performed without retained rollback/migration evidence.

## 11. Acceptance criteria

The requirement is complete only when concrete tests and released-runtime evidence prove all of the following:

1. SentryCode runs successfully with no consumers configured.
2. CRA alone receives the same governed findings/evidence and CRA context as the current proven path.
3. Two consumers can be enabled simultaneously.
4. Their required scanner sets are combined into one deterministic effective scan plan.
5. One repository/revision is scanned once and its normalized findings/evidence are reused for both consumers.
6. Each consumer receives only findings/evidence allowed by its own adapter/profile.
7. Consumer-specific IDs are added only in that consumer's adapter mapping, not the canonical finding/evidence model.
8. One consumer being offline does not block delivery to another.
9. Retry is durable and idempotent per consumer through process/container restart.
10. Missing requested scanner/runtime capability is reported explicitly and does not become false PASS coverage.
11. Cross-tenant/project delivery/readback is denied fail closed.
12. No consumer receives SentryCode database credentials and no direct cross-module DB access exists.
13. Upgrade from the current CRA-specific release preserves existing authoritative findings/evidence and CRA delivery history as required by the migration design.
14. Full SentryCode test suite, focused adapter tests, PostgreSQL migration tests, restart/recovery tests and released-image acceptance pass.

## 12. Recommended implementation sequence

1. Introduce consumer-neutral adapter/config contracts and canonical envelope with no runtime behavior change.
2. Move current CRA selection/mapping/publishing behind a CRA adapter and prove behavior equivalence.
3. Generalize CRA delivery persistence into per-consumer durable delivery/failure isolation.
4. Implement effective scan-plan resolution from standalone policy plus enabled consumer requirements.
5. Audit Cyber's current contracts and add the first non-CRA adapter using the real Cyber contract.
6. Prove two-consumer released-runtime fan-out and restart/upgrade durability before declaring the architecture production-ready for the next release.

## 13. Non-goals

This requirement does not:

- move CRA or Cyber interpretation into SentryCode;
- make SentryCode dependent on CRA, Cyber or Core for standalone operation;
- create a generic event broker;
- add runtime-security telemetry/scanners by itself;
- permit direct database sharing;
- replace the existing SentryCode evidence authority;
- claim that a technical finding alone establishes regulatory compliance.
