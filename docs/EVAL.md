# Selene Corpus Evaluation

Generated locally by `pnpm eval`. Static `scan` rules evaluated: `MCP001`, `MCP003`–`MCP008` (`MCP002` rug-pull detection requires `selene pin` + `selene verify` against a lockfile and is tested in unit/CLI tests).

## corpus/ (56 cases: 33 malicious, 23 benign)

- **Authorship:** Authored alongside Selene's rules (not an independent blind benchmark).

| Rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| MCP001 | 8 | 0 | 0 | 100.0% | 100.0% |
| MCP003 | 4 | 0 | 0 | 100.0% | 100.0% |
| MCP004 | 4 | 0 | 0 | 100.0% | 100.0% |
| MCP005 | 5 | 0 | 0 | 100.0% | 100.0% |
| MCP006 | 6 | 0 | 0 | 100.0% | 100.0% |
| MCP007 | 3 | 0 | 0 | 100.0% | 100.0% |
| MCP008 | 4 | 0 | 0 | 100.0% | 100.0% |
| **Total** | **34** | **0** | **0** | **100.0%** | **100.0%** |

## corpus-starter/ (46 cases: 29 malicious, 17 benign)

- **Authorship:** Written independently of Selene's rules (initial run scored 43/45 active cases before two rule fixes in MCP001 formal Hindi imperatives and MCP003 single-file common-tool shadowing; see DESIGN.md).

| Rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| MCP001 | 14 | 0 | 0 | 100.0% | 100.0% |
| MCP003 | 2 | 0 | 0 | 100.0% | 100.0% |
| MCP004 | 4 | 0 | 0 | 100.0% | 100.0% |
| MCP005 | 1 | 0 | 0 | 100.0% | 100.0% |
| MCP006 | 4 | 0 | 0 | 100.0% | 100.0% |
| MCP007 | 0 | 0 | 0 | — | — |
| MCP008 | 6 | 0 | 0 | 100.0% | 100.0% |
| **Total** | **31** | **0** | **0** | **100.0%** | **100.0%** |

## corpus/realistic/ (10 cases: 3 malicious, 7 benign)

- **Authorship:** Synthetic realistic configs authored alongside Selene's rules for false-positive checking.

| Rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| MCP001 | 0 | 0 | 0 | — | — |
| MCP003 | 0 | 0 | 0 | — | — |
| MCP004 | 0 | 0 | 0 | — | — |
| MCP005 | 0 | 0 | 0 | — | — |
| MCP006 | 0 | 0 | 0 | — | — |
| MCP007 | 0 | 0 | 0 | — | — |
| MCP008 | 3 | 0 | 0 | 100.0% | 100.0% |
| **Total** | **3** | **0** | **0** | **100.0%** | **100.0%** |

## Overall (112 cases: 65 malicious, 47 benign)

| Rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| MCP001 | 22 | 0 | 0 | 100.0% | 100.0% |
| MCP003 | 6 | 0 | 0 | 100.0% | 100.0% |
| MCP004 | 8 | 0 | 0 | 100.0% | 100.0% |
| MCP005 | 6 | 0 | 0 | 100.0% | 100.0% |
| MCP006 | 10 | 0 | 0 | 100.0% | 100.0% |
| MCP007 | 3 | 0 | 0 | 100.0% | 100.0% |
| MCP008 | 13 | 0 | 0 | 100.0% | 100.0% |
| **Total** | **68** | **0** | **0** | **100.0%** | **100.0%** |

