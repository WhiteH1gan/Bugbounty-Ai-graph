# Rule DSL v1.0

Rules are YAML documents evaluated against a `DataFlow` object. A match produces
a hypothesis at a given evidence level; it never produces a verdict.

## Rule shape

```yaml
id: r-dom-xss
family: xss
primitive: injection
when:
  flow.sink.class: dom
  flow.sink.api: "innerHTML|document.write"
  flow.source.controllability: high
  flow.context.type: attribute
promote:
  status: hypothesized
  evidence_level: E2
```

## Fields

| Field | Meaning |
|---|---|
| `id` | unique rule id |
| `family` | internal taxonomy family |
| `primitive` | attack primitive (see ontology/taxonomy.yaml) |
| `when` | match predicates; dot-path keys over the flow object |
| `on` values | exact string, `a|b` alternatives, or `*` glob |
| `promote.status` | hypothesis status on first match |
| `promote.evidence_level` | static evidence level granted by the rule |
| `unknowns` | declared unknowns added to the hypothesis |
| `counter_evidence` | static counter-evidence signals (checked at runtime) |

## Matching semantics

- Keys are dot-paths: `flow.source.controllability` (matched against the data
  flow of a finding).
- If the resolved value is a list, the predicate matches when any element matches.
- `"a|b"` matches when any alternative equals the value.
- `"*"` matches any non-empty value.
- `>threshold` / `<threshold` compare numerically when possible.

## Example

```yaml
id: r-ssrf
family: server_side
primitive: ssrf
when:
  flow.sink.class: http_client
  flow.sink.api: "fetch|urllib|requests|java.net.URL"
  flow.source.controllability: high
promote:
  status: hypothesized
  evidence_level: E2
unknowns:
  - outbound_egress_restricted
```
