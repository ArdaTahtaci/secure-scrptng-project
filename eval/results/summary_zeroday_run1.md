### Overall (llama3.2:3b, 15 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Key-term coverage (mean, 0–1) | 0.51 | 0.42 |
| CWE identified correctly | 2/13 | 4/13 |
| Retrieval hit@4 (expected source retrieved) | – | 7/15 |
| Valid citation markers | – | 14/15 |
| Median latency (s) | 24.6 | 42.4 |
| Mean prompt tokens | 395.0 | 1784.07 |
| Mean generation speed (tok/s) | 14.44 | 12.21 |
| Mean prompt processing (tok/s) | 132.08 | 1527.38 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| safe | 2 | 0.5 | 0.0 |
| zeroday | 13 | 0.51 | 0.49 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| Z01 | zeroday | 1.0 | 0.0 | False | False | False | True | – | 24.6/40.1 |
| Z02 | zeroday | 0.5 | 0.5 | True | False | False | True | – | 22.5/19.0 |
| Z03 | zeroday | 0.33 | 0.0 | False | False | False | True | – | 28.3/52.6 |
| Z04 | zeroday | 1.0 | 1.0 | False | True | True | True | – | 19.9/48.9 |
| Z05 | zeroday | 0.5 | 0.5 | False | False | False | True | – | 21.0/37.7 |
| Z06 | zeroday | 0.5 | 1.0 | False | True | True | True | – | 33.1/34.5 |
| Z07 | zeroday | 1.0 | 1.0 | False | True | True | True | – | 24.4/48.1 |
| Z08 | zeroday | 0.33 | 0.33 | False | False | True | True | – | 20.6/52.9 |
| Z09 | zeroday | 0.5 | 0.5 | False | False | False | True | – | 43.7/43.9 |
| Z10 | zeroday | 0.5 | 1.0 | True | True | True | True | – | 47.0/58.4 |
| Z11 | zeroday | 0.0 | 0.0 | False | False | False | True | – | 24.6/38.1 |
| Z12 | zeroday | 0.0 | 0.0 | False | False | False | True | – | 22.5/50.1 |
| Z13 | zeroday | 0.5 | 0.5 | False | False | True | False | – | 15.8/35.7 |
| Z14 | safe | 1.0 | 0.0 | – | – | False | True | – | 46.1/38.9 |
| Z15 | safe | 0.0 | 0.0 | – | – | True | True | – | 37.2/42.4 |
