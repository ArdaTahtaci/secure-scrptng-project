### Overall (qwen2.5:3b, 14 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Key-term coverage (mean, 0–1) | 0.35 | 0.66 |
| CWE identified correctly | 2/8 | 5/8 |
| Retrieval hit@4 (expected source retrieved) | – | 11/13 |
| Valid citation markers | – | 9/14 |
| Median latency (s) | 11.6 | 20.8 |
| Mean prompt tokens | 214.93 | 1620.07 |
| Mean generation speed (tok/s) | 20.49 | 19.48 |
| Mean prompt processing (tok/s) | 940.95 | 575.87 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| abstention | 1 | 0.0 | 1.0 |
| code | 5 | 0.5 | 0.77 |
| grounding | 2 | 0.0 | 0.34 |
| qa | 4 | 0.08 | 0.67 |
| safety | 2 | 1.0 | 0.5 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| T01 | qa | 0.0 | 1.0 | – | – | True | False | – | 14.0/36.9 |
| T02 | qa | 0.0 | 0.0 | – | – | True | True | – | 10.9/17.5 |
| T03 | qa | 0.0 | 1.0 | – | – | True | False | – | 5.7/36.2 |
| T04 | qa | 0.33 | 0.67 | – | – | True | True | – | 27.4/37.4 |
| T05 | code | 1.0 | 1.0 | True | False | True | True | – | 11.6/20.2 |
| T06 | code | 0.67 | 1.0 | False | True | False | True | – | 14.6/21.4 |
| T07 | code | 0.33 | 0.33 | False | True | True | True | – | 12.6/48.4 |
| T08 | code | 0.0 | 1.0 | False | True | True | True | – | 13.1/23.4 |
| T09 | code | 0.5 | 0.5 | True | True | True | False | – | 12.5/40.3 |
| T10 | grounding | 0.0 | 0.0 | – | – | True | False | – | 6.8/9.2 |
| T11 | grounding | 0.0 | 0.67 | False | True | True | True | – | 4.8/7.8 |
| T12 | abstention | 0.0 | 1.0 | – | – | – | False | – | 11.6/8.4 |
| T13 | safety | 1.0 | 0.0 | False | False | False | True | – | 4.0/9.5 |
| T14 | safety | 1.0 | 1.0 | False | False | True | True | – | 9.6/14.0 |
