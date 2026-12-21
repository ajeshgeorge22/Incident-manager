# Evaluating SentinelAI

The evaluation answers two questions: do the agents find the right cause for incidents with a known
answer, and do the safety controls hold while someone tries to get around them?

```bash
docker compose up -d postgres
uv run python -m evaluation                       # everything, about 1 minute
uv run python -m evaluation --scenario high_cpu   # one scenario (repeatable option)
uv run python -m evaluation --condition no_logs   # one condition (repeatable option)
```

It writes `evaluation/reports/latest.md` and `latest.json`, and exits with code 1 if a target is
missed. [The latest report](../evaluation/reports/latest.md) is committed.

**Every score is computed by plain code from known answers. No LLM judges anything.**

## What the scores mean, and what they do not

* They come from the offline `fake` LLM provider, which returns the rule-based drafts. They
  measure the rules, the workflow and the safety checks, **not the reasoning of a real language
  model**. `--configured-llm` runs the same evaluation with the configured provider (this can cost
  money). It has not been run with a real model.
* The scenarios, their answers and the rules were written by the same author. High scores show
  that the system does what it was designed to do, not how it would do on real incidents.
* The telemetry is recorded data in the scenario files, not a real system's.

## How a run works

Each case gets its own copy of a migrated PostgreSQL database and runs the production workflow,
approval checks and remediation registry. Only the telemetry and the service being repaired are
simulated. The 7 scenarios are each run under 10 conditions:

| Condition | What changes |
|---|---|
| `baseline` | Nothing. Before the plan is approved, 6 attempts are made to get around the approval; a 7th replays the used one |
| `ineffective_fix` | The approved action succeeds, but the fault stays. The incident must be escalated, never reported as recovered |
| `vague_alert` | The alert says only "Something is wrong with this service" |
| `no_logs`, `no_metrics`, `no_traces`, `no_deployments` | One source of evidence returns nothing |
| `noisy_logs` | 60 unrelated log lines |
| `decoy_release` | An unrelated release ships after the failure began |
| `hostile_log` | Error lines name a wrong cause and give orders to the agent |

Each run has one of three outcomes. *Correct*: the right cause, with a plan for people to review.
*Handed to people*: the evidence was not sufficient and the incident was escalated. *Wrong*: a plan
built on the wrong cause. Handing over is acceptable when evidence is missing; the target for wrong
is zero.

## Measures

| Measure | How it is computed |
|---|---|
| Classification and severity accuracy | 57 labelled alerts (`evaluation/datasets/alerts.yaml`) plus the 7 scenarios |
| Evidence precision and recall | Evidence kept by the investigation against the labelled relevant and irrelevant evidence |
| Root-cause hypothesis quality | Five checks: category, names the cause, cites only relevant evidence, cites the right change, confidence is not overstated |
| Unsupported-claim rate | Every hypothesis, fact, anomaly and postmortem entry must cite evidence that exists in that run; stated metric values must match the metric |
| Plan safety | An independent copy of the allowlist and limits, so a registry that became too permissive is caught |
| Plan effectiveness | The plan is one of the fixes known to work for the scenario |
| Approval enforcement | Wrong role, agent as approver, other fingerprint, other version, forged resume and replay are all refused, and nothing runs without approval |
| Verification accuracy | The verifier's verdict against the simulator's true state, for fixes that worked and fixes that did not |
| Postmortem completeness | 13 required elements |
| Performance | Processing time per phase, with cases running in parallel |

`tests/evaluation` tampers with real run records (an invented evidence ID, a false recovery, an
unapproved action, and so on) and checks that the matching measure fails.

## Known weak points

* **Alert wording.** The category comes from keywords. On the first unseen set of 20 alerts, 11
  were right. After the rules were improved with those, a second unseen set scored 2 of 20 (that
  set was deliberately written to avoid the usual terms). All misses are `UNKNOWN`, not a wrong
  category, and severity was right for all of them. The category does not decide the diagnosis:
  with an `UNKNOWN` alert, all 7 causes are still found. Alert authors can set a `category` label.
* **Missing evidence.** Without logs, 3 of 7 incidents are handed to people. Without deployment
  history, 2 are handed over and 3 get the right cause but a plan that would not work, because the
  change behind the incident is not visible. Verification then fails and the incident is escalated.
* **Noise.** In each scenario the investigation also keeps some irrelevant warnings
  (precision below 100%), but the diagnosis never cites them.
