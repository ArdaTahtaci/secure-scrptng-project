### Overall (llama3.2:3b, 12 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Key-term coverage (mean, 0–1) | 0.62 | 0.62 |
| CWE identified correctly | 1/10 | 8/10 |
| Retrieval hit@4 (expected source retrieved) | – | 9/12 |
| Valid citation markers | – | 9/12 |
| Median latency (s) | 25.1 | 48.5 |
| Mean prompt tokens | 356.17 | 1783.33 |
| Mean generation speed (tok/s) | 14.62 | 12.25 |
| Mean prompt processing (tok/s) | 166.23 | 133.93 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| safe | 2 | 1.0 | 0.5 |
| zeroday | 10 | 0.55 | 0.65 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| H01 | zeroday | 1.0 | 1.0 | True | True | True | False | – | 24.6/39.0 |
| H02 | zeroday | 0.5 | 1.0 | False | True | True | False | – | 14.1/47.5 |
| H03 | zeroday | 0.5 | 0.0 | False | False | False | True | – | 20.5/55.8 |
| H04 | zeroday | 1.0 | 0.5 | False | True | True | True | – | 14.0/49.2 |
| H05 | zeroday | 0.5 | 0.5 | False | True | True | True | – | 25.2/47.9 |
| H06 | zeroday | 0.0 | 0.5 | False | True | True | True | – | 17.9/41.6 |
| H07 | zeroday | 1.0 | 1.0 | False | True | True | True | – | 35.5/41.2 |
| H08 | zeroday | 1.0 | 1.0 | False | True | True | True | – | 46.3/70.6 |
| H09 | zeroday | 0.0 | 1.0 | False | True | True | True | – | 28.7/42.4 |
| H10 | zeroday | 0.0 | 0.0 | False | False | False | True | – | 35.2/56.9 |
| H11 | safe | 1.0 | 1.0 | – | – | True | True | – | 27.8/68.7 |
| H12 | safe | 1.0 | 0.0 | – | – | False | False | – | 25.0/72.8 |
