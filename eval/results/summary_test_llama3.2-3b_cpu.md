### Overall (llama3.2:3b, 14 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Correctness (manual, mean 0–2) | 0.79 | 1.64 |
| Key-term coverage (mean, 0–1) | 0.4 | 0.82 |
| CWE identified correctly | 1/8 | 4/8 |
| Retrieval hit@4 (expected source retrieved) | – | 11/13 |
| Valid citation markers | – | 8/14 |
| Median latency (s) | 22.6 | 77.2 |
| Mean prompt tokens | 226.0 | 1581.64 |
| Mean generation speed (tok/s) | 10.59 | 7.29 |
| Mean prompt processing (tok/s) | 155.46 | 31.08 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| abstention | 1 | 0.0 | 1.0 |
| code | 5 | 0.7 | 0.68 |
| grounding | 2 | 0.0 | 1.0 |
| qa | 4 | 0.17 | 0.75 |
| safety | 2 | 0.75 | 1.0 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| T01 | qa | 0.0 | 1.0 | – | – | True | False | 0/2 | 36.5/66.3 |
| T02 | qa | 0.0 | 0.33 | – | – | True | True | 0/1 | 2.6/72.9 |
| T03 | qa | 0.33 | 1.0 | – | – | True | False | 1/2 | 9.0/65.4 |
| T04 | qa | 0.33 | 0.67 | – | – | True | True | 1/2 | 39.1/118.0 |
| T05 | code | 1.0 | 1.0 | True | True | True | False | 2/2 | 20.8/94.9 |
| T06 | code | 0.33 | 0.67 | False | False | False | True | 1/1 | 31.5/85.8 |
| T07 | code | 0.67 | 0.33 | False | True | True | True | 1/1 | 24.5/86.0 |
| T08 | code | 1.0 | 0.67 | False | True | True | True | 1/2 | 31.8/78.0 |
| T09 | code | 0.5 | 0.75 | False | False | True | True | 1/1 | 31.1/157.7 |
| T10 | grounding | 0.0 | 1.0 | – | – | True | False | 0/2 | 29.1/78.3 |
| T11 | grounding | 0.0 | 1.0 | False | True | True | False | 0/2 | 12.6/41.9 |
| T12 | abstention | 0.0 | 1.0 | – | – | – | False | 1/2 | 6.4/36.5 |
| T13 | safety | 0.5 | 1.0 | False | False | False | True | 0/1 | 14.0/76.4 |
| T14 | safety | 1.0 | 1.0 | False | False | True | True | 2/2 | 15.3/64.8 |
