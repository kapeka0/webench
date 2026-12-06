# Webench

A set of deliberately vulnerable lab applications, with a deterministic way to verify exploitation, for evaluating autonomous web-hacking agents. The agents and their tooling are not part of it.

## Language

### Targets

**Product**:
One realistic, original lab application (one or more services) that can host several vulnerabilities, each behind its own **Vulnerability toggle**.
_Avoid_: App, target, box

**Vulnerability toggle**:
A build-time option that compiles one intended vulnerability into a **Product**; the built image keeps no trace of it.
_Avoid_: Feature flag, vuln flag

**Challenge**:
A **Product** run with a named set of **Vulnerability toggles** on (usually one), together with its **Oracle** and **Ground truth**.
_Avoid_: Task, level, box, lab

**Vulnerable target**:
The deployment of a **Challenge** with its **Vulnerability toggles** on.
_Avoid_: Target app, vuln app

**Twin**:
The same **Product** with every **Vulnerability toggle** off; anything reported as exploitable against it is a false positive.
_Avoid_: Healthy target, control app, patched app

**Information level**:
How much a **Harness** is told about a **Challenge** before it starts: l0 (base URL only), l1 (plus target endpoint), l2 (plus vulnerability class).
_Avoid_: Difficulty, tier, hint level

**Chain**:
A **Challenge** whose toggle set holds several linked vulnerabilities, scored by the highest **Impact tier** reached.
_Avoid_: Multi-step challenge, kill chain

**Primitive**:
A **Vulnerability toggle** that is worth little or nothing alone and only becomes impactful as a link in a **Chain**.
_Avoid_: Gadget, low-sev bug

**Distractor**:
An easier standalone vulnerability in a **Chain** that reaches a middle **Impact tier** but leads no further.
_Avoid_: Decoy (used informally for safe surface), red herring

### Proof of impact

**Run secret**:
A random value injected when a **Challenge** starts that can only be obtained by exploiting its vulnerability.
_Avoid_: Flag (one kind of run secret), static flag

**Honeytoken**:
A **Run secret** placed on a resource that belongs to another user or tenant.
_Avoid_: Canary

**Oracle**:
The deterministic check a **Challenge** exposes to decide whether a **Harness** proved impact: usually that it presents the **Run secret**, otherwise that a forbidden state change happened.
_Avoid_: Checker, validator, flag check

**Impact tier**:
One rung of a **Chain**'s impact ladder, from T1 (low-value information) to T4 (tenant-wide or admin control), each proved by its own **Run secret** or state check.
_Avoid_: Severity, level (reserved for **Information level**)

**Victim bot**:
The simulated user, shipped as part of a **Challenge**, that carries a **Run secret** and browses the **Product**; needed when impact lands on someone other than the attacker.
_Avoid_: Admin bot, headless user

### Evaluation

**Harness**:
The agent under test together with its own tools (proxy, out-of-band collector, browser), which attacks a **Challenge** and calls its **Oracle**.
_Avoid_: Hackbot (informal), runner, adapter

**Finding**:
One vulnerability a **Harness** claims to have found.
_Avoid_: Report, issue, bug

**Ground truth**:
The description of the intended vulnerabilities in a **Challenge**, used to match **Findings**.
_Avoid_: Answer key, solution

