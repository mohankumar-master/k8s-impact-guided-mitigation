# TRIM: impact-guided mitigation of container breaches in multi-tenant Kubernetes

Code and data of the manuscript *TRIM: Impact-guided mitigation of container breaches with minimal disruption in multi-tenant Kubernetes clouds* (Mohan Kumar T G, Sanjay H A).

Given an identified workload or identity, TRIM computes what it can affect and searches for the smallest set of Kubernetes changes that removes the avoidable part while the declared calls and recorded API requests keep working. A Jenkins pipeline plans, applies, verifies, and rolls back if a service fails.

**Defensive scope.** Incidents are records (who was identified, which secrets were read). Nothing hostile is run on the cluster.

| Path | Content |
|---|---|
| `tenlab/mitigate.py` | Actions, planner (greedy and exhaustive), strategies for comparison |
| `tenlab/live.py` | Applies actions to the cluster and measures service loss |
| `tenlab/impact.py`, `tenlab/lab.py` | Impact closure and laboratory |
| `ci/respond.py` | Pipeline stages plan, apply, verify, rollback |
| `results/m2/live.jsonl` | One record per live run |
| `results/m2/sim.jsonl` | Static evaluation of 800 incidents |
| `results/m2/pipeline.jsonl` | Pipeline runs with complete and incomplete contracts; `pipeline_break.jsonl` holds the 12 runs in which every hidden dependency is cut |

## Reproduce

```bash
python3 stats2.py                      # all numbers from the raw files
cd figures && python3 make_figures.py

# with a cluster (KUBECONFIG set, image lab/tenantapp:1 loaded on the workers)
python3 sim2.py                        # static evaluation, needs the cluster only for the built-in roles
python3 campaign2.py                   # 24 incidents, 7 strategies, about 2 hours
python3 pipe_exp.py; python3 pipe_break.py; python3 summ.py   # needs Jenkins on 127.0.0.1:8081
```

The software was written with the help of the AI assistant Claude (Anthropic); see the declaration in the manuscript. Licence: MIT.
