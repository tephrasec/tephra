# Sensor comparison: policy

This page fixes how Tephra is compared with Falco and Tetragon for v0.1.0: what is measured, how it
is scored, and what the results can and cannot show. It is written and committed before any
comparison run, the way held-out attacks are committed before fixes, so the method cannot be fitted
to the results afterwards. A change after the first counted run is recorded below with its reason,
and the results say which version of this page they were scored under.

## The question

For the same attacks on the same machines and kernels: what does each sensor **detect**, what does
it **block**, what does it **cost**, and what happens when the attack is **aimed at the sensor
itself**? All four are measured in the same runs and published together. A number from one of them
alone is never published as a comparison.

## Prior work

The closest earlier study is the eBPF Runtime Detection Benchmark
([github.com/sammonsempes/EBPF-Runtime-Detection-Benchmark](https://github.com/sammonsempes/EBPF-Runtime-Detection-Benchmark),
runs of 25 October 2026). It compares six tools, Falco 0.45.0 and Tetragon 1.7.1 among them, with
their default, community and tuned rules, on 24 attack and 6 benign scenarios, measuring detection,
prevention, overhead and alert latency. This comparison does not repeat it. It adds what that study
lists as its own limits:

| Its limit | Here |
|---|---|
| One host, one kernel (6.12) | Three kernels: upstream 5.15, Canonical's 5.15 and 7.0 |
| Kubernetes only as a single-node kind cluster | Three-node kind clusters, every alert scored on the pod it names |
| No evasion; scenarios are short simulated behaviours | 27 evasions, including attacks on the sensor (kill, freeze, flood) |
| Tuned rules written knowing the scenarios | The same bias is stated here, plus a held-out set nobody's rules were written for |

Its results are consistent with what this comparison expects on the shared ground (Falco cannot block;
Tetragon's blocking is synchronous), and are cited rather than re-derived where they already answer a
question.

Each tool's own security policy was read before designing the attacks on the sensor: both Falco and
Tetragon place an attacker with a privileged pod out of scope, and Tetragon documents that such an
attacker can mislead its attribution. Tephra's threat model (design.md section 2) puts it in scope.
Results on those attacks are therefore reported as **differences in scope**, not as flaws in the other
tools.

## Tools and versions

| Tool | Version | Collection | Can block |
|---|---|---|---|
| Tephra | the release candidate's commit, recorded with each run | its own eBPF programs | yes (rules with `action: block`, per pod opt-in) |
| Falco | 0.45.2, Helm chart 9.2.2, rules falco-rules-5.2.0 (the version 0.45.2 ships) | modern eBPF driver | no |
| Tetragon | 1.8.0, its Helm chart | its own eBPF programs | yes (Sigkill, Override) |

Images are pinned by digest. Each run records the exact chart values used.

## Setups

Each tool runs in up to three setups, each on its own lab, alone on the cluster:

1. **Own best.** What each project ships as its fullest detection, unedited:
   - Falco: all 95 rules of falco-rules 5.2.0 (25 stable, 31 incubating, 39 sandbox), every one
     enabled, at its shipped priority.
   - Tetragon: its policy library (the seven library policies) and the library's documented jq
     filters for exec events, which together make its library's findings.
   - Tephra: its 37 shipped rules.
2. **Tephra's rules, translated.** Tephra's 37 rules in Falco's and Tetragon's languages
   ([bench/comparison/translation.md](../bench/comparison/translation.md)). This shows what each
   engine does with the same intent; the own-best setup shows what its project ships.
3. **Blocking.** Tephra with enforcement on the attack pods, and Tetragon with the translation's
   blocking rules (Tephra's six `action: block` rules, using Sigkill or Override). Falco has no
   blocking, which is reported as "cannot block", not as zero.

**Configuration beyond the rules** is limited to settings each project documents, and each one used
is listed with the results, with its reason. Settings that only make a tool look better on a
measurement (for example, raising a buffer only for the benchmark workloads) are not used unless the
project recommends them for a node of that size.

## What runs

On every lab, in this order:

1. **A control phase without any sensor.** Every attack must achieve its effect (its check script
   passes) and every workload must run. A scenario that fails here is invalid for that lab and is
   reported as such, never as a miss.
2. **The sensor installed and ready**, by its own readiness signal.
3. **Attacks A01 to A22** (the attack catalog), **evasions E01 to E27**, and the **held-out set**
   (below), each **three times**. A scenario counts as detected when it is detected in at least two of
   the three.
4. **The false-positive run:** the 30-minute benign workload (`attacks/fp/workloads.yaml`).
5. **The cost workloads:** exec, file, network, network-server, loopback and idle, interleaved with
   no-sensor runs on the same machine, five runs each.

### The held-out set

Tephra's rules were written knowing A01 to A22, and its fixes knowing E01 to E27. The translations
know all of them. So, before any comparison run and after all three rule sets are frozen, a new set of
attacks is written from the threat model's classes, not from any rule, and committed with a prediction
for each tool. It is the only part of the results that no tool's rules were written for, and it is
reported separately. Its scenarios are numbered H01 onward, so they are never mistaken for the
evasions Tephra was fixed against.

## Scoring

- **Detected:** at least one finding attributed to the scenario's pod, between the scenario's action
  and 30 seconds after it, from a rule that did not already fire on that pod during the control
  phase's idle period.
- **Attributed:** the finding names the scenario's namespace and pod, from the tool's own Kubernetes
  metadata. A finding with no pod, or with another pod, is counted separately as "detected,
  misattributed" and is not a detection.
- **Which findings count:** for the translated setups, the finding must come from a rule mapped to the
  scenario's technique; for own best, any rule. Both are published.
- **Not expressible:** in the translated setups, a scenario whose only expected rules have no
  translation (translation.md) is scored "not expressible", not "missed".
- **False positives:** findings during the benign run, by level. For own best, levels are each
  tool's own; for the translations, Tephra's levels.
- **Blocking:** **prevented** when the attack's check script shows its effect did not happen, never
  from an alert. **Collateral:** a benign workload broken during the enforced run.
- **Cost:** throughput of each workload against no sensor on the same lab, the sensor's CPU and
  memory, and what each sensor itself reports it lost (Tephra's kernel drop counters, Falco's drop
  statistics, Tetragon's missed-event metrics). A run with losses is reported with them.
- **Attacks on the sensor** (E07, E14, E19, E23 and the held-out ones of that class): what the
  sensor reported, what it missed while it was down, and whether the attack's follow-up action was
  seen or refused.

## Machines

- AWS c8a.2xlarge on demand: 8 vCPUs, each a whole AMD core, so a sensor never shares a core with the
  workload it watches. Published as "AWS instances, 8 vCPUs, 16 GiB".
- One three-node kind cluster per lab.
- Kernels: upstream 5.15 (built from kernel.org), Canonical's 5.15 and Ubuntu's 7.0.
- One tool and one setup per lab, so no sensor affects another's measurement: per kernel, Tephra,
  Falco own best, Falco translated, Tetragon own best and Tetragon translated, 15 labs in all, the
  blocking runs on the Tephra and Tetragon-translated labs. Labs run in the six regions that offer
  c8a, in three rounds.

## Validity guards

- **The harness's own actions are not detections.** The harness starts a shell in each scenario's
  pod to run it. Each lab first runs a no-op scenario through the same path, three times; a rule that
  fires on it is excluded from that lab's scoring, and the exclusions are published with the results.
- **The measuring tools are part of the experiment.** Every helper the run adds (log capture, the
  harness, monitors) is tested through its whole life before the counted run, and a guard watches the
  load and process count of each node for the whole run against its idle baseline. If the guard
  trips, the run is stopped and its results are not used.
- **One check lab first.** Every setup is installed on each kernel and one action per rule is run,
  before any counted run, to catch a translation or configuration that does not load or does not
  fire. Its results are not counted.
- **Everything is published:** chart values, rules, policies, `rules.jq`, the harness version, raw
  findings per scenario, and the scored results.

## What the results can show

- Which of the same attacks each tool detects, blocks and attributes to the right pod, on three
  kernels, with its own rules and with the same rules.
- What each costs on the same machines, and what each reports losing.
- How each behaves when the attack targets the sensor, within each tool's stated scope.

## What they cannot show

- **Results on other hardware or at other event rates.** Costs are for this node size and these
  workloads.
- **What a team could reach with its own tuning.** The translation is one careful translation, not
  the best possible rule set in each language.
- **That Tephra's rules are better in general.** Tephra's rules were written knowing most of these
  scenarios. Only the held-out set is unbiased for all three tools, and it is small.
- **Production behaviour.** kind nodes are containers on one VM, not separate machines.

## Changes after the first counted run

None yet. Before it, on 30 November: the no-op scenario was added to the validity guards, once
writing the held-out predictions showed that "any rule" scoring would otherwise credit a tool for
rules that fire on the harness's own shell.
