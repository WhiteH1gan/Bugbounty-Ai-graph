# BUGBOUNTY-Ω v1.0

A Vulnerability Reasoning System (Attack-Surface Intelligence Layer).
Not a scanner: a payload is merely one possible action.

Full specification: `docs/SPECIFICATION.md`

## Concepts

- Four separated graphs: Knowledge (what is known), Observation (what was
  observed), State (what is true), Attack (what could connect to what).
- Vulnerability = Unexpected Transition + Reachable State + Security-Relevant Effect.
- Data-flow state machine `S0 Untrusted → … → S8 Observable Impact`.
- Evidence grading `E0 … E5`; hypothesis status
  `UNKNOWN → HYPOTHESIZED → SUPPORTED → VERIFIED → REPORTED`.
- Capability chains over primitives subject to
  Reachable ∧ Compatible ∧ Authorized-Scope ∧ Evidence-Sufficient.

## Layout

```
docs/SPECIFICATION.md     specification v1.0
schemas/*.json            JSON Schema for canonical objects
ontology/*.yaml           node types, edge types, taxonomy, state machines
dsl/RULE_DSL.md           rule DSL reference
dsl/rules.yaml            example rules
src/omega/                Python reference implementation
tests/                    unit tests
```

## Reference implementation

```python
from omega import Pipeline
from omega.models import DataFlow, FlowNode

pipeline = Pipeline()

flow = DataFlow(
    id="f1",
    source=FlowNode("source", class_name="query", type="query", controllability="high"),
    sink=FlowNode("sink", class_name="dom", api="innerHTML"),
    context=FlowNode("context", class_name="browser", type="attribute"),
)

findings = pipeline.run(target="https://app.example/", flows=[flow])

for finding in findings:
    print(omega.render(finding))
```

## Test

```
python -m unittest discover -s tests -v
```


SPECIFICATION.md :

```
# BUGBOUNTY-Ω v1.0 Specification

Status: Draft 1.0
Repository layout:

```
bugbounty-omega/
├── docs/SPECIFICATION.md   this document
├── schemas/*.schema.json   JSON Schema for the canonical objects
├── ontology/               YAML: node types, edge types, taxonomy, state machines
├── dsl/                    rule DSL reference + example rules
└── src/omega/              Python reference implementation
```

## 1. Principles

BUGBOUNTY-Ω is a Vulnerability Reasoning System, not a scanner. A payload is merely
one possible action; it is never the core of the system. The core is a chain of
questions:

```
WHAT IS POSSIBLE?
WHY IS IT POSSIBLE?
WHAT STATE CHANGED?
WHICH BOUNDARY MOVED?
WHAT CAPABILITY APPEARED?
WHAT EVIDENCE SUPPORTS IT?
WHAT IMPACT FOLLOWS?
```

### 1.1 Observed ≠ Inferred ≠ Verified

Four graphs are kept strictly separate:

| Graph | Question | Content |
|---|---|---|
| Knowledge Graph | What is known? | taxonomy (CWE/OWASP/CAPEC/CVE), primitives, capabilities, techniques |
| Observation Graph | What was observed? | requests, responses, events, behavior signals, evidence |
| State Graph | What is true about the target? | assets, identities, data objects, states, transitions (spatial + temporal) |
| Attack Graph | What could connect to what? | hypotheses, capabilities, chains, impact |

Separation prevents the common disease of security tools: treating an observed
coincidence as a verified fact.

## 2. Vulnerability model

A vulnerability is defined as:

```
Vulnerability =
    Unexpected Transition
  + Reachable State
  + Security-Relevant Effect
```

### 2.1 Data-flow state machine

Formalized from the informal `S0..S6` pipeline:

```
S0 Untrusted
S1 Accepted
S2 Parsed
S3 Normalized
S4 Transformed
S5 Interpreted
S6 Cross-Boundary
S7 Privileged
S8 Observable Impact
```

- An **Allowed State Transition** is one the target's processing model authorizes.
- An **Unexpected State Transition** is one that is not authorized (skips a required
  stage, crosses a trust boundary without an authorization check, or reaches a
  privileged state via an unprivileged path).

This definition covers XSS, SQLi, SSRF, IDOR, race conditions, and AI security
alike, because each reduces to "some input reached a state it must not reach."

The machine is declared in `ontology/state_machine.yaml` and implemented in
`src/omega/state_machine.py`.

## 3. Four graphs

### 3.1 Knowledge Graph

- Node types: taxonomy nodes (CWE, OWASP, CAPEC, CVE examples), internal ontology
  nodes, primitives, capabilities, techniques, tools, MCP interfaces, non-human
  identities.
- Edge types: `maps_to`, `example_of`, `requires`, `enables`, `composes_with`,
  `grants`, `can_reach`, `is_a`, `related_to`.

Taxonomy is **not** locked to OWASP. OWASP is a risk/awareness taxonomy; CWE is a
weakness taxonomy (itself graph-like, with chain/composite relationships); CAPEC
describes attack patterns. An internal node carries mappings to all of them:

```
Internal Node
├── CWE Mapping
├── OWASP Mapping
├── CAPEC Mapping
└── CVE Examples
```

Never `Internal Node = CWE`. OWASP 2025 numbering is used (e.g. Injection is
A05:2025); CWE version 4.20 is referenced.

### 3.2 Observation Graph

Stores what was actually observed: requests, responses, headers, bodies, events,
behavior signals (reflection, timing, error deltas, side effects), reproductions,
and contradictions. Every observation has provenance.

### 3.3 State Graph

`G = (V, E, T)` where V = entities/states, E = relations/transitions,
T = temporal ordering. This models vulnerabilities that are not visible in a single
request:

```
State(t0) → Event(t1) → Mutation(t2) → Async Worker(t3) → Persistence(t4) → Secondary Consumer(t5)
```

Enables: race conditions, TOCTOU, stored XSS, cache poisoning, webhook chains,
async authorization, event-driven workflows.

### 3.4 Attack Graph

Nodes: hypotheses, capabilities, impacts. Edges: `exploits`, `composes_with`,
`leads_to`, `grants_capability`, `reaches_impact`.

An attack chain is no longer `vuln → vuln → vuln`. It is:

```
Capability → Transformation → Boundary Crossing → New Capability → Impact
```

## 4. Capability graph and primitive algebra

A node type `capability` is added. Example:

```
Endpoint
└── grants ──► Read(User)
      │
      ▼
   Resource A
```

An attack chain composes primitives `P1 ⊕ P2 ⊕ ... ⊕ Pn`, but a composition is
valid only when:

```
Compatible(P1, P2, Context) = True
```

and the whole chain is subject to:

```
Reachable
∧ Compatible
∧ Authorized-Scope
∧ Evidence-Sufficient
```

This is the basis of the chain discovery engine (`build_chains`).

## 5. Hypothesis engine

A hypothesis carries:

```
Hypothesis H
├── Prior
├── Evidence
├── Contradictory Evidence
├── Unknowns
├── Confidence
└── Provenance
```

Confidence is a number, but a number alone is not truth. Example:

```
H: Potential DOM XSS
Evidence:         + controllable source, + candidate sink, + compatible context
Counter-evidence: - sanitizer detected
Unknown:          ? framework transformation
Status:           SUSPICIOUS
```

Status machine:

```
UNKNOWN → HYPOTHESIZED → SUPPORTED → VERIFIED → REPORTED
                  ↘            ↘
               DISPROVEN    DISPROVEN
```

The system must not "celebrate" a single `innerHTML` sighting as confirmed.

## 6. Evidence grading

```
E0 No Evidence
E1 Metadata
E2 Static Indicator
E3 Behavioral Signal
E4 Reproducible Verification
E5 Impact Demonstrated
```

A finding aggregates:

```
Finding
├── Confidence
├── Evidence Level
├── Impact
├── Exploitability
└── Reproducibility
```

The report generator must not report "Potential SSRF" as "Verified SSRF with
demonstrated impact".

## 7. Attack-surface entropy and chain potential

Initial ranking uses a weighted sum `AS = w1*E + w2*I + ...`. Real entropy is a
distribution over dimensions:

```
H(Input), H(Parser), H(Identity), H(Technology), H(TrustBoundary), H(StateTransition)

AttackSurfaceComplexity = Σ Hᵢ + Coupling + BoundaryDensity
```

`Chain Potential` asks: how many plausible paths exist from a primitive to an
important capability? — not "how large is the surface?"

## 8. Finding fingerprint (DNA)

Two findings can share a family yet differ in DNA:

```
dna:
  source:        { type: query, controllability: high }
  data:          { type: string }
  parser:        { type: html }
  context:       { type: attribute }
  transformation: [decode, normalize]
  sink:          { class: dom }
  boundary:      { from: untrusted, to: browser-execution }
  privilege:     { level: user }
  persistence:   { persistent: false }
  observability: { reflection: true, behavior: unknown }
```

DNA is used for clustering, deduplication, and historical learning.

## 9. AI security is an execution context, not a separate tree

AI is a first-class execution context in the state graph:

```
Untrusted Input → LLM → Tool Selection → MCP Interface → External System
```

Prompt injection alone is an input issue; `Prompt Injection + Tool Capability +
Weak Authorization + Sensitive Resource` is an attack path — the same primitive
composition used everywhere else.

Non-Human Identities (NHI) follow OWASP 2025: secret leakage, insecure
authentication, overprivileged NHI, long-lived secrets.

## 10. Canonical finding object

The canonical object is the DNA of a finding:

```yaml
finding:
  id: str
  version: str

  target:
    asset:
    endpoint:
    component:

  hypothesis:
    class:
    primitive:
    preconditions:

  flow:
    source:
    transformations:
    parser:
    context:
    sink:

  security:
    boundary_crossings:
    capability_delta:
    privilege_delta:

  temporal:
    states:
    events:
    ordering:

  evidence:
    observations:
    reproductions:
    contradictions:
    provenance:

  assessment:
    confidence:
    evidence_level:
    exploitability:
    impact:
    severity:

  taxonomy:
    cwe:
    owasp:
    capec:
    cve_examples:

  remediation:
    controls:
    architectural_fix:

  status:  # unknown | hypothesized | supported | verified | reported | disproven
```

The JSON Schema lives in `schemas/finding.schema.json`.

## 11. Reference pipeline

```
AUTHORIZED SCOPE
   ↓
RECON ENGINE → ASSET GRAPH
   ↓
STATE GRAPH
   ↓
SOURCE/SINK GRAPH
   ↓
CONTEXT ENGINE
   ↓
HYPOTHESIS ENGINE
   ↓
DETECTION ENGINE ⇄ KNOWLEDGE GRAPH
   ↓
CORRELATION ENGINE
   ↓
ATTACK GRAPH
   ↓
CAPABILITY CHAINS
   ↓
SAFE VERIFIER
   ↓
EVIDENCE GRAPH
   ↓
RISK ENGINE
   ↓
FINDING OBJECT
   ↓
REPORT ENGINE
```

## 12. Definition

```
Ω =
  Asset Intelligence
+ State Modeling
+ Source/Sink Analysis
+ Context Reasoning
+ Hypothesis Testing
+ Capability Composition
+ Attack-Path Correlation
+ Evidence Provenance
+ Risk Reasoning
```

```

RULE_DSL.md :

```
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

```

rules.yaml :

```

- id: r-dom-xss
  family: xss
  primitive: injection
  when:
    flow.sink.class: dom
    flow.sink.api: "innerHTML|document.write|outerHTML|insertAdjacentHTML"
    flow.source.controllability: high
    flow.context.type: "attribute|html|javascript"
  promote:
    status: hypothesized
    evidence_level: E2
  unknowns:
    - framework_transformation

- id: r-sqli
  family: injection
  primitive: injection
  when:
    flow.sink.class: sql
    flow.sink.api: "execute|query|rawQuery|SqlQuery"
    flow.source.controllability: high
  promote:
    status: hypothesized
    evidence_level: E2

- id: r-ssrf
  family: ssrf
  primitive: ssrf
  when:
    flow.sink.class: http_client
    flow.sink.api: "fetch*|urllib*|requests*|java.net.URL*|HttpURLConnection*"
    flow.source.controllability: high
  promote:
    status: hypothesized
    evidence_level: E2
  unknowns:
    - outbound_egress_restricted

- id: r-idor
  family: idor
  primitive: idor
  when:
    flow.source.type: "query|path"
    flow.source.controllability: high
    flow.context.type: authorization
    flow.security.authorization: "none|weak"
  promote:
    status: hypothesized
    evidence_level: E2

- id: r-prompt-injection
  family: ai_execution
  primitive: prompt_injection
  when:
    flow.context.type: llm
    flow.sink.class: mcp
    flow.source.controllability: high
  promote:
    status: hypothesized
    evidence_level: E2
  unknowns:
    - tool_authorization

```

edges.yaml :

```
version: 1.0
description: BUGBOUNTY-Omega ontology edge types. source/target restrict node types; "any" allows all.

edge_types:
  maps_to:
    plane: knowledge
    source: [taxonomy_node]
    target: [cwe, owasp, capec, cve_example]
    semantics: internal node maps to an external taxonomy entry
  example_of:
    plane: knowledge
    source: [cve_example]
    target: [taxonomy_node]
    semantics: real-world exemplar illustrates an internal node
  is_a:
    plane: knowledge
    source: any
    target: any
    semantics: subtype relationship
  related_to:
    plane: knowledge
    source: any
    target: any
    semantics: generic semantic link
  requires:
    plane: knowledge
    source: [primitive, hypothesis]
    target: [capability, mcp_interface, nhia]
    semantics: execution prerequisite
  enables:
    plane: knowledge
    source: [capability]
    target: [capability]
    semantics: capability makes another reachable
  grants:
    plane: knowledge
    source: [endpoint, component, identity, nhia]
    target: [capability]
    semantics: entity grants a capability over a resource
  can_reach:
    plane: knowledge
    source: [component, service, mcp_interface]
    target: [service, resource]
    semantics: component can reach an internal service/resource
  composes_with:
    plane: attack
    source: [primitive, hypothesis]
    target: [primitive, hypothesis]
    semantics: "P1 (circle-plus) P2 valid composition; conditions checked at runtime"
    conditions:
      - field: context
        operator: equal
        value: attacker_controlled_flow
  tool_call:
    plane: attack
    source: [hypothesis]
    target: [mcp_interface]
    semantics: hypothesis path reaches an MCP interface (AI execution context)
  exploits:
    plane: attack
    source: [hypothesis]
    target: [taxonomy_node]
    semantics: hypothesis exploits a weakness family
  leads_to:
    plane: attack
    source: [hypothesis, capability_chain]
    target: [hypothesis, capability_chain]
    semantics: one chain step leads to the next
  grants_capability:
    plane: attack
    source: [capability_chain]
    target: [capability]
    semantics: a realized chain grants a capability
  reaches_impact:
    plane: attack
    source: [capability_chain]
    target: [impact]
    semantics: chain reaches a security impact
  transitions_to:
    plane: state
    source: [state]
    target: [state]
    semantics: state machine transition, allowed or unexpected
  crosses_boundary:
    plane: state
    source: [state]
    target: [trust_boundary]
    semantics: data crosses a trust boundary
  has_state:
    plane: state
    source: [asset, endpoint, component, identity, data_object]
    target: [state]
    semantics: entity is in a given state
  observed:
    plane: observation
    source: [request, response, event, behavior_signal]
    target: [observation]
    semantics: artifact was observed
  flows_to:
    plane: observation
    source: [source]
    target: [sink]
    semantics: data flows from source to sink
```

hypothesis_machine.yaml :

```

version: 1.0
description: Hypothesis status machine.

statuses:
  - unknown
  - hypothesized
  - supported
  - verified
  - reported
  - disproven

transitions:
  unknown: [hypothesized, disproven]
  hypothesized: [supported, disproven]
  supported: [verified, disproven]
  verified: [reported]
  reported: []
  disproven: []

promotion_rules:
  unknown_to_hypothesized:
    min_evidence_level: E2
    min_supporting: 1
  hypothesized_to_supported:
    min_evidence_level: E3
    min_supporting: 2
  supported_to_verified:
    min_evidence_level: E4
    reproduction_required: true
  verified_to_reported:
    impact_assessed: true
  any_to_disproven:
    contradicting_evidence_required: true
```

nodes.yaml :

```version: 1.0
description: BUGBOUNTY-Omega ontology node types, grouped by plane.

planes:
  knowledge:
    description: What is known.
    node_types:
      taxonomy_node:
        description: internal ontology node; carries cwe/owasp/capec/cve mappings
        attributes: [id, family, description]
      primitive:
        description: attack primitive (injection, ssrf, idor, race, ...)
        attributes: [id, family, preconditions]
      capability:
        description: action an actor can perform on a resource
        attributes: [id, action, resource, authorization]
      cwe:
        attributes: [id, name, abstraction]
      owasp:
        attributes: [id, name, year]
      capec:
        attributes: [id, name]
      cve_example:
        attributes: [id, summary]
      technique:
        attributes: [id, source]
      tool:
        attributes: [id, purpose]
      mcp_interface:
        attributes: [id, protocol]
      nhia:
        description: non-human identity
        attributes: [id, type, lifetime]

  observation:
    description: What was observed.
    node_types:
      observation:
        attributes: [id, kind, detail, provenance]
      request:
        attributes: [id, method, url, headers, body]
      response:
        attributes: [id, status, headers, body]
      event:
        attributes: [id, name, timestamp, entity]
      behavior_signal:
        attributes: [id, kind, value]
      data_flow:
        attributes: [id, source, sink, context]
      source:
        attributes: [id, type, controllability]
      transformation:
        attributes: [id, kind]
      parser:
        attributes: [id, type]
      context:
        attributes: [id, type]
      sink:
        attributes: [id, class, api]

  state:
    description: What is true about the target.
    node_types:
      asset:
        attributes: [id, kind, address, tech_stack]
      endpoint:
        attributes: [id, path, method, auth]
      component:
        attributes: [id, role, version]
      resource:
        attributes: [id, sensitivity]
      service:
        attributes: [id, protocol, internal]
      identity:
        attributes: [id, human, nhia]
      data_object:
        attributes: [id, type, sensitivity]
      state:
        attributes: [id, name, stage]
      trust_boundary:
        attributes: [id, from, to, auth_required]

  attack:
    description: What could connect to what.
    node_types:
      hypothesis:
        attributes: [id, class, primitive, status]
      evidence:
        attributes: [id, level, kind]
      capability_chain:
        attributes: [id, steps, resulting_capability]
      impact:
        attributes: [id, kind, severity]
      finding:
        attributes: [id, status]

```

state_machine.yaml :

```
version: 1.0
description: Data-flow state machine. An unexpected transition is a vulnerability ingredient.

states:
  S0: { name: untrusted, description: input under attacker control }
  S1: { name: accepted, description: input accepted by the application }
  S2: { name: parsed, description: input parsed by a parser }
  S3: { name: normalized, description: canonicalized / normalized }
  S4: { name: transformed, description: decoded / transformed / re-encoded }
  S5: { name: interpreted, description: executed or interpreted in a context }
  S6: { name: cross_boundary, description: crosses a trust boundary }
  S7: { name: privileged, description: operates with elevated privilege }
  S8: { name: observable_impact, description: security-relevant effect observable }

allowed_transitions:
  S0: [S1]
  S1: [S2]
  S2: [S3, S4, S5]
  S3: [S4, S5]
  S4: [S5]
  S5: [S6, S8]
  S6: [S8]
  S7: [S8]
  S8: []

unexpected_transitions:
  - from: S0
    to: S5
    label: direct_interpretation_of_untrusted
    reason: untrusted input reaches interpretation without validation stages
    context: { sink_class: [dom, sql, os_command, template, deserializer] }
  - from: S1
    to: S5
    label: unvalidated_interpretation
    reason: accepted input interpreted without parsing or normalization
  - from: S5
    to: S7
    label: privilege_escalation_without_authorization
    reason: interpreted input operates privileged without authorization check
  - from: S6
    to: S7
    label: boundary_crossing_without_authorization
    reason: boundary crossed but no authorization gate observed
  - from: S7
    to: S8
    label: privileged_impact
    reason: privileged state produces observable impact

```

taxonomy.yaml :

```
version: 1.0
description: Internal taxonomy with CWE (4.20) / OWASP (2025) / CAPEC / CVE mappings.

internal_nodes:
  - id: injection
    family: input_handling
    mappings:
      cwe: [CWE-74, CWE-79, CWE-89, CWE-94, CWE-77]
      owasp: [A05:2025, A03:2025]
      capec: [CAPEC-153]
      cve_examples: [CVE-2021-44228]

  - id: ssrf
    family: server_side
    mappings:
      cwe: [CWE-918]
      owasp: [A10:2025]
      capec: [CAPEC-664]
      cve_examples: []

  - id: idor
    family: authorization
    mappings:
      cwe: [CWE-639]
      owasp: [A01:2025]
      capec: [CAPEC-87]
      cve_examples: []

  - id: race_condition
    family: concurrency
    mappings:
      cwe: [CWE-362, CWE-367]
      owasp: []
      capec: [CAPEC-26]
      cve_examples: []

  - id: cache_poisoning
    family: caching
    mappings:
      cwe: [CWE-116]
      owasp: []
      capec: [CAPEC-141]
      cve_examples: []

  - id: web_cache_deception
    family: caching
    mappings:
      cwe: [CWE-116, CWE-345]
      owasp: []
      capec: [CAPEC-141]
      cve_examples: []

  - id: request_smuggling
    family: parsing
    mappings:
      cwe: [CWE-444]
      owasp: []
      capec: [CAPEC-33]
      cve_examples: []

  - id: prototype_pollution
    family: input_handling
    mappings:
      cwe: [CWE-1321]
      owasp: []
      capec: []
      cve_examples: []

  - id: jwt_abuse
    family: identity
    mappings:
      cwe: [CWE-345, CWE-347]
      owasp: [A07:2025]
      capec: []
      cve_examples: []

  - id: prompt_injection
    family: ai_execution
    mappings:
      cwe: [CWE-74, CWE-77]
      owasp: [A05:2025, AI1]
      capec: [CAPEC-242]
      cve_examples: []

  - id: nhia_compromise
    family: identity
    mappings:
      cwe: [CWE-798, CWE-522, CWE-276]
      owasp: [A07:2025, NHI]
      capec: []
      cve_examples: []

  - id: zip_slip
    family: path
    mappings:
      cwe: [CWE-22]
      owasp: []
      capec: [CAPEC-126]
      cve_examples: []

  - id: xss
    family: input_handling
    mappings:
      cwe: [CWE-79]
      owasp: [A03:2025]
      capec: [CAPEC-63]
      cve_examples: []

primitives:
  - id: injection
    family: input_handling
    preconditions: [attacker_controls_input, interpreter_present]
  - id: ssrf
    family: server_side
    preconditions: [attacker_controls_url, server_fetches_remote]
  - id: idor
    family: authorization
    preconditions: [attacker_controls_identifier, weak_authorization]
  - id: race
    family: concurrency
    preconditions: [async_processing, check_then_use]
  - id: cache_deception
    family: caching
    preconditions: [shared_cache, cache_key_confusion]
  - id: prompt_injection
    family: ai_execution
    preconditions: [untrusted_input, llm, tool_selection]
  - id: prototype_pollution
    family: input_handling
    preconditions: [object_merge, attacker_controls_keys]

composable_pairs:
  - id: ssrf_to_idor
    left: ssrf
    right: idor
    context: attacker_controlled_flow
  - id: injection_to_xss
    left: injection
    right: xss
    context: attacker_controlled_flow
  - id: prompt_to_ssrf
    left: prompt_injection
    right: ssrf
    context: tool_with_fetch
  - id: jwt_to_idor
    left: jwt_abuse
    right: idor
    context: attacker_controlled_flow

```