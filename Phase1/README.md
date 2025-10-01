# Phase 1

## How to Run
1. Download the cleaned file from [here](https://drive.google.com/file/d/1g5waIXfjJvli6uKpIFbYvunDV8oL7Eag/view?usp=sharing) and put it in your neo4j folder(e.g., `<neo4j-root>/import/`).
2. Execute all Cypher scripts in the `cypher/` directory (order as indicated by file prefixes, if any).

> **Note:** Nodes are merged from both a small local (dummy) dataset and a synthetic dataset.

---

## What is “Attackable”?
Using **dataflow** information and **logs**, we compute three metrics for threat analysis:

- **pExploit** — estimated likelihood an attacker can exploit the path.
- **controlStrength** — residual risk from controls on the path (lower is better).
- **attackCost** — effort/resources required for an attacker to exploit the path.

The synthetic logs and the generated **ATTACKABLE** edges are in `Synthetic_data/`. There three kind of ATTACKABLE files for simulation purposes.

---

## controlStrength (v)
**controlStrength** summarizes how safe (or risky) a connection between two products is, based on four factors (each in \[0,1\], higher = worse):

- **a — Accessibility / Exposure:** how easy the system is to reach (e.g., open/anonymous access).
- **c — Configuration Hygiene:** quality of configuration (fewer errors/misconfigs = better).
- **e — Exploitability / Activity:** signs of probing/exploitation (failed writes, repeated bad requests).
- **h — Hardening (residual weakness):** remaining weakness in protections (certs, encryption, auth).  
  *Higher h means more weakness remains.*

We combine them as:

\[
v = a \times c \times e \times h
\]

- **Smaller v → better** (lower residual risk).
- If you prefer “bigger = better,” use **1 − v** for display.


### Example: Good Edge
- **Protocol:** OPC-UA  
- **Source Product:** `SCADA1`  
- **Destination Product:** `OPCServer2`

**Derived factors (from OPC-UA logs):**
- **a (Accessibility):** `0.05`  
  - ~5% sessions use **Anonymous**; most use `SignAndEncrypt`.
- **c (Config Hygiene):** `0.06`  
  - Very few `BadNotWritable`, `BadNodeIdUnknown`, `BadUserAccessDenied`.
- **e (Exploitability):** `0.04`  
  - Low failed writes; no repeated bad actions from the same client.
- **h (Hardening residual weakness):** `0.90`  
  - ~90% sessions use **certificate-based** auth (strong TLS posture).

**Result:**
\[
v = 0.05 \times 0.06 \times 0.04 \times 0.90 = 0.000108
\]
**Interpretation:** Very low residual risk for this edge.

## pExploit
**pExploit(u, v)** is the *residual probability* that an attacker can successfully exploit the path from node **u → v** (for example, a client → server connection), after accounting for both:

- the exploitability of known vulnerabilities on the target (`epss(u,v)`), and  
- the current strength (or weakness) of controls on that path (`controlStrength(u,v)`).

### Formula

Residual exploit probability — `pExploit(u, v)`

pExploit(u, v) = epss(u, v) * (1 - controlStrength(u, v))

**Definitions**
- epss(u, v) or epss_prob: combined EPSS for CVEs applicable to the target v (0..1)
- controlStrength(u, v): residual control weakness on the path u→v (0..1)
\]

### Given (example inputs)
- Per-CVE EPSS values for the target (applicable CVEs):  
  `epss_list = e = [0.20, 0.05, 0.01]`  
  (CVE1: 0.20, CVE2: 0.05, CVE3: 0.01)

  `epss_prob = 1 - ∏(1 - e_i)`
- `controlStrength(u, v) = 0.20` (residual weakness; higher = more weakness)

## riskWeight

`riskWeight(u, v)` expresses **how much the business cares** about the edge **u → v** *if it were exploited*.  
It captures **impact/criticality** (blast radius, safety, data sensitivity, privilege) and **context** (exposure, third-party, zone crossing).  
Use it to prioritize edges with higher potential harm even when their `pExploit` is similar.

### Formula
`riskWeight(u, v) = pExploit(u, v) * (criticality(v) / 10)`
**Definitions**
- `pExploit(u, v)` ∈ [0,1]: residual probability the edge `u → v` can be exploited (after controls).
- `criticality(v)` ∈ [0,10]: numeric business/operational criticality of the target `v` (0 = not critical, 10 = most critical).
- `riskWeight(u, v)` ∈ [0,1]: combined likelihood × impact score for prioritization.

## attackCost
An additive signal capturing **exploitability**, **complexity**, **vector**, **EPSS**, and **criticality**:

`attackCost(u, v) = Base + f_AC + f_AV + Epss_factor + Crit_factor`

**Term definitions (suggested meanings/scales)**
- `Base` — constant baseline effort or baseVector score in cvss (e.g., 1.0).
- `f_AC` — **Access Complexity** cost (e.g., network position, prerequisite footholds).
- `f_AV` — **Attack Vector** cost (e.g., local/adjacent/network; higher = harder).
- `Epss_factor` — penalty/credit based on EPSS (e.g., lower EPSS ⇒ higher cost to succeed).
- `Crit_factor` — cost/drag from target criticality constraints (e.g., extra controls/approvals on high-critical assets increase attacker effort).

> Use any consistent scaling (e.g., each term on 0–2). Higher `attackCost` ⇒ **harder** (more resources/steps) for an attacker to exploit the edge.


### Access Complexity mapping — `f_AC(attackComplexity)`
| attackComplexity | value |
|---|---:|
| `LOW`    | 0.2 |
| `MEDIUM` | 0.3 |
| `HIGH`   | 0.6 |
| `NONE`   | 0.1 |

> Interpretation: higher `f_AC` means the attack is **harder** to reach/initiate (so contributes more to `attackCost`).

### Attack Vector mapping — `f_AV(attackVector)`
| attackVector | value |
|---|---:|
| `NETWORK`  | 0.2 |
| `ADJACENT` | 0.3 |
| `LOCAL`    | 0.5 |
| `NONE`     | 0.1 |

> Interpretation: higher `f_AV` means the exploit requires closer proximity or more effort (local/physical is harder than network).

---




