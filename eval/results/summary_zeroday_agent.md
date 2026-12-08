### Overall (llama3.2:3b, 15 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Key-term coverage (mean, 0–1) | 0.51 | 0.76 |
| CWE identified correctly | 2/13 | 13/13 |
| Retrieval hit@4 (expected source retrieved) | – | 13/15 |
| Valid citation markers | – | 11/15 |
| Median latency (s) | 24.6 | 48.5 |
| Mean prompt tokens | 395.0 | 1831.73 |
| Mean generation speed (tok/s) | 14.44 | 12.19 |
| Mean prompt processing (tok/s) | 132.08 | 1580.92 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| safe | 2 | 0.5 | 0.0 |
| zeroday | 13 | 0.51 | 0.87 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| Z01 | zeroday | 1.0 | 1.0 | False | True | True | False | – | 24.6/48.7 |
| Z02 | zeroday | 0.5 | 0.5 | True | True | True | True | – | 22.5/47.3 |
| Z03 | zeroday | 0.33 | 0.67 | False | True | True | True | – | 28.3/71.4 |
| Z04 | zeroday | 1.0 | 1.0 | False | True | True | False | – | 19.9/61.9 |
| Z05 | zeroday | 0.5 | 1.0 | False | True | True | True | – | 21.0/13.6 |
| Z06 | zeroday | 0.5 | 1.0 | False | True | True | True | – | 33.1/42.3 |
| Z07 | zeroday | 1.0 | 0.67 | False | True | True | True | – | 24.4/48.5 |
| Z08 | zeroday | 0.33 | 1.0 | False | True | True | False | – | 20.6/53.4 |
| Z09 | zeroday | 0.5 | 0.5 | False | True | True | False | – | 43.7/48.4 |
| Z10 | zeroday | 0.5 | 1.0 | True | True | True | True | – | 47.0/40.4 |
| Z11 | zeroday | 0.0 | 1.0 | False | True | False | True | – | 24.6/41.7 |
| Z12 | zeroday | 0.0 | 1.0 | False | True | False | True | – | 22.5/70.3 |
| Z13 | zeroday | 0.5 | 1.0 | False | True | True | True | – | 15.8/43.5 |
| Z14 | safe | 1.0 | 0.0 | – | – | True | True | – | 46.1/56.5 |
| Z15 | safe | 0.0 | 0.0 | – | – | True | True | – | 37.2/65.8 |
