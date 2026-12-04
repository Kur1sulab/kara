# parity golden fixture 台账

本目录由 `go generate ./internal/parity` 从 `engine-go/docs/parity-samples/` 生成，
不要手改：改留证或改 `normalize.go` 的转换口径后重新生成。
`TestParityFixturesAreDerivedFromArchive` 会逐字节回放，手改即红。

| fixture | 来源留证 | 记录数 | 可现跑对拍 |
|---|---|---|---|
| `api_direct_lan.jsonl` | `api_direct_lan_stdout.txt` | 5 | 否（目标站已不存在） |
| `api_r302.jsonl` | `api_r302_stdout.txt` | 71 | 否（目标站已不存在） |
| `fp_r302.jsonl` | `fp_r302_stdout.txt` | 1 | 否（目标站已不存在） |
| `mock_matrix.jsonl` | `mock_matrix_7scenarios.txt` | 14 | 是（mockweb 回环，TestParityGoMatchesArchivedPython） |
| `patchdiff_fixture.jsonl` | `patchdiff_fixture_stdout.txt` | 7 | 否（目标站已不存在） |
| `paths_r302.jsonl` | `paths_r302_stdout.txt` | 22 | 否（目标站已不存在） |

## 边界（必须如实写在这里）

- golden 来自**历史存档**，不是本次重新执行 Python 得到的。Python 引擎已不在仓库，
  因此这套 fixture 证明的是「Go 当前输出 = 当年 Python 输出」，**不是**「Go 与今天某个 Python 实现一致」。
- `mock_matrix.jsonl` 的 14 条记录可以在本机用 mockweb 回环现跑复现（不联网、不启 Python）。
- 其余 5 份是单侧 stdout 存档，目标站已不存在，只能挡判定措辞漂移，不能当实时对拍。
