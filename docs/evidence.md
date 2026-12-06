# Evidence, policy, and timing

The [v1 schema](../schemas/v1.schema.json) describes audit intent, trusted authorization, normalized evidence, and reports. Evidence schema versions are independent of CLI versions. The CLI enforces input sizes, exact configuration field names, unique object keys, valid identifiers, and causal relationships. Audit intent defines the experiment. Trusted authorization limits what the CLI may execute.

The CLI validates input before analysis. Its evidence engine evaluates normalized events against policy and produces findings for the report renderer. Offline ingestion and active audit receivers use the same normalized model. An active audit adds client and optional independent PostgreSQL observations and evaluates each attempt separately.

## Lifecycle evidence

Operations have stable attempt-local identities and optional parent identities. Distinct events describe start, cancellation initiation or reception, propagation, active work, stop, resource acquisition and release, cleanup, and deadline forwarding. Application completion, client completion, and span completion each have their own event. Repeated observations retain their provenance.

Use explicit operation policies for required work, bounded cleanup, detached work, and excluded work. The closest explicit scope takes precedence. Detached work creates a distinct cancellation boundary. An excluded or permitted scope is represented separately from a verified termination.

For OTLP instrumentation, use the span attributes `haltwitness.attempt.id`, `haltwitness.operation.id`, `haltwitness.parent.id`, `haltwitness.scope`, `haltwitness.clock`, and `haltwitness.uncertainty_ns` as applicable. Emit named span events such as `haltwitness.started`, `haltwitness.cancel_received`, and `haltwitness.stopped` for independently meaningful lifecycle observations. Use `resource.id` on resource events. A forwarded deadline event uses `deadline.expected_ns` and `deadline.forwarded_ns` measured at the forwarding boundary in the same units. HTTP deadline conventions are application-owned. An ordinary span's end contributes trace evidence and cannot verify operation termination.

## Observation windows and timing

An observation window covers one attempt, operation, and event type. A producer may assert closure with `haltwitness.observation_complete`, using `observation.kind`, `observation.opening_ns`, `observation.continuous`, `observation.unfiltered`, and `observation.closed`. Use a source in trusted authorization or the offline policy only after establishing its actual event capture and delivery guarantees. A closed source must have delivered all events up to the stated cutoff. Gaps, sampling, visibility loss, and delayed delivery can make an absence inconclusive.

A definitive timing violation requires the lower bound to exceed the limit. A verified requirement needs sufficient positive evidence or a trusted closed scope whose bounds prove the result. Comparisons across clocks require an explicit shared basis and applicable uncertainty. PostgreSQL samples bound what can be inferred about the observed query. A disappeared row can reflect insufficient visibility or lost identity. An independently observed active query can prove continued activity and can remain right-censored at the end of observation.

The report distinguishes `VERIFIED`, `CONFIRMED_VIOLATION`, `SUSPECTED_VIOLATION`, and `INCONCLUSIVE`. Timing envelopes describe elapsed time and sample uncertainty. They provide no measurement of CPU, memory, or financial cost.

## Compact lifecycle logs

Use OTLP trace and span identifiers and parent links when they already describe the work. For a service that emits application-owned lifecycle observations, a compact lifecycle document avoids repeating the clock, source, operation, and timestamps for every event. The CLI normalizes it into the same evidence model it uses for OTLP and normalized JSON.

```json
{
  "version": 1,
  "format": "lifecycle",
  "definition": "inventory",
  "source": "inventory-adapter",
  "clock": "unix",
  "attempts": [{
    "id": "request-1",
    "operations": {
      "query": {
        "scope": "required",
        "observed": {"started": 10000000, "stopped": [31000000, 43000000]}
      }
    }
  }]
}
```

A timestamp is an exact nanosecond value or a pair of earliest and latest bounds. Use an object with `at` and optional resource and deadline budget fields for an observation that carries more information. Use an array of these objects for repeated events of the same kind. An optional `id` distinguishes observations that otherwise have identical fields. Identical observations without IDs get the same synthesized identity. Supply a service label when the operation ID is insufficient.

For resource evidence, group observations under a checkout or lease ID. Each supplied field is one observed event and accepts the same nanosecond timestamp or bounds as an ordinary observation.

```json
{
  "resources": {
    "connection/7": {
      "acquired": 10000000,
      "active": [28000000, 30000000],
      "released": [31000000, 43000000]
    }
  }
}
```

Include the `resources` map inside the operation. Omit a field when the producer lacks that observation. An omitted `released` field leaves release unobserved, even if the operation has stopped. Use the existing `observed` form for multiple activity samples or explicit event IDs.

For live audits, send compact JSON with `POST /v1/lifecycle` to the authorized loopback receiver. Use the attempt ID supplied by the audit client. Repeat the same operation identity and scope across partial payloads. The client supplies its cancellation observation, so application instrumentation normally records start, receipt, and actual stop. Use the shared `unix` clock only when these observations have a compatible time basis. Express uncertainty with explicit bounds.

The optional `complete` map records continuous, unfiltered, and closed observation windows by event kind. Add one only when the producer captured the entire interval and finished delivery. An imported declaration counts toward verification only for a source explicitly trusted through policy or authorization.

## Map existing OpenTelemetry span events

The optional `otlpEvents` map matches a source by its exact OpenTelemetry `service.name` and then matches an already emitted span event by name. Use it through `analyze --policy`, `audit --policy`, or inline on audit intent. The [example policy](../examples/otlp-policy.yml) maps the inventory-style worker's start, receipt, active, and stop events. Canonical `haltwitness.*` event names continue to work.

A mapping preserves the event timestamp, identifiers, span ancestry, service provenance, clock, and uncertainty. Configure the clock and attempt correlation as usual. For resource events, the matched event must carry `resource.id`. A mapping cannot grant completeness or turn a missing event into evidence. During a live audit, the receiver admits fully decoded evidence before each attempt's cutoff and only to that attempt. An acknowledgement indicates receipt, and completeness still depends on an explicitly trusted closed window.

A requested PostgreSQL probe remains an incomplete requirement when no query can be uniquely identified. A missing row, a stale identity, or observer failure can leave a gap even after an independently observed start. The report lists the caller and operation at each boundary and gives separate findings for operation stop and an acquired resource's release.
