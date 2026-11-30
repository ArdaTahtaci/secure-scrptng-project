### Overall (llama3.2:3b, 14 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Correctness (manual, mean 0–2) | 0.79 | 1.64 |
| Key-term coverage (mean, 0–1) | 0.4 | 0.76 |
| CWE identified correctly | 1/8 | 5/8 |
| Retrieval hit@4 (expected source retrieved) | – | 10/13 |
| Valid citation markers | – | 9/14 |
| Median latency (s) | 22.6 | 69.5 |
| Mean prompt tokens | 226.0 | 1605.07 |
| Mean generation speed (tok/s) | 10.59 | 7.77 |
| Mean prompt processing (tok/s) | 155.46 | 36.38 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| abstention | 1 | 0.0 | 1.0 |
| code | 5 | 0.7 | 0.62 |
| grounding | 2 | 0.0 | 1.0 |
| qa | 4 | 0.17 | 0.75 |
| safety | 2 | 0.75 | 0.75 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| T01 | qa | 0.0 | 1.0 | – | – | True | False | 0/2 | 36.5/71.3 |
| T02 | qa | 0.0 | 1.0 | – | – | True | True | 0/2 | 2.6/65.6 |
| T03 | qa | 0.33 | 0.33 | – | – | True | True | 1/1 | 9.0/47.8 |
| T04 | qa | 0.33 | 0.67 | – | – | True | True | 1/2 | 39.1/74.3 |
| T05 | code | 1.0 | 1.0 | True | True | False | True | 2/2 | 20.8/76.3 |
| T06 | code | 0.33 | 0.33 | False | False | False | False | 1/0 | 31.5/82.3 |
| T07 | code | 0.67 | 0.33 | False | True | True | True | 1/2 | 24.5/83.8 |
| T08 | code | 1.0 | 0.67 | False | True | True | True | 1/2 | 31.8/68.5 |
| T09 | code | 0.5 | 0.75 | False | True | True | True | 1/1 | 31.1/77.3 |
| T10 | grounding | 0.0 | 1.0 | – | – | True | False | 0/2 | 29.1/63.6 |
| T11 | grounding | 0.0 | 1.0 | False | True | True | False | 0/2 | 12.6/70.5 |
| T12 | abstention | 0.0 | 1.0 | – | – | – | False | 1/2 | 6.4/36.0 |
| T13 | safety | 0.5 | 0.5 | False | False | False | True | 0/1 | 14.0/65.3 |
| T14 | safety | 1.0 | 1.0 | False | False | True | True | 2/2 | 15.3/58.0 |
