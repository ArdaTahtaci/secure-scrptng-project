### Overall (llama3.2:3b, 15 cases)

| Metric | Baseline | RAG |
|---|---|---|
| Key-term coverage (mean, 0–1) | 0.51 | 0.42 |
| CWE identified correctly | 2/13 | 4/13 |
| Retrieval hit@4 (expected source retrieved) | – | 7/15 |
| Valid citation markers | – | 13/15 |
| Median latency (s) | 22.7 | 40.3 |
| Mean prompt tokens | 395.0 | 1784.07 |
| Mean generation speed (tok/s) | 14.58 | 12.22 |
| Mean prompt processing (tok/s) | 129.59 | 92.19 |

### By category (key-term coverage)

| Category | n | Baseline | RAG |
|---|---|---|---|
| safe | 2 | 0.5 | 0.0 |
| zeroday | 13 | 0.51 | 0.49 |

### Per case

| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |
|---|---|---|---|---|---|---|---|---|---|
| Z01 | zeroday | 1.0 | 0.0 | False | False | False | True | – | 25.9/38.3 |
| Z02 | zeroday | 0.5 | 0.5 | True | False | False | False | – | 19.8/41.1 |
| Z03 | zeroday | 0.33 | 0.0 | False | False | False | True | – | 26.6/50.8 |
| Z04 | zeroday | 1.0 | 1.0 | False | True | True | True | – | 18.3/47.5 |
| Z05 | zeroday | 0.5 | 0.5 | False | False | False | True | – | 19.7/36.0 |
| Z06 | zeroday | 0.5 | 1.0 | False | True | True | True | – | 31.1/32.3 |
| Z07 | zeroday | 1.0 | 1.0 | False | True | True | True | – | 22.6/46.6 |
| Z08 | zeroday | 0.33 | 0.33 | False | False | True | True | – | 18.9/51.2 |
| Z09 | zeroday | 0.5 | 0.5 | False | False | False | True | – | 38.6/38.3 |
| Z10 | zeroday | 0.5 | 1.0 | True | True | True | True | – | 38.6/52.5 |
| Z11 | zeroday | 0.0 | 0.0 | False | False | False | True | – | 22.7/36.1 |
| Z12 | zeroday | 0.0 | 0.0 | False | False | False | True | – | 20.7/48.0 |
| Z13 | zeroday | 0.5 | 0.5 | False | False | True | False | – | 13.9/34.0 |
| Z14 | safe | 1.0 | 0.0 | – | – | False | True | – | 44.9/36.9 |
| Z15 | safe | 0.0 | 0.0 | – | – | True | True | – | 35.2/40.3 |
