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
