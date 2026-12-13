# M0 实测读数（口令审计）

> 复算机：Windows / Rust 1.100.1 / release（`lto = true`、`codegen-units = 1`）/ 单线程 / 本地盘。
> 语料全部由 `scripts/pwaudit_corpus.py` 合成（12 个词 × 6 种风格，算法 md5 / sha1 / sha256，`--seed 7`），不含任何真实口令数据。

## 1. 复算命令

```powershell
python -X utf8 scripts/pwaudit_corpus.py --n 1000 --out out/corpus1k.jsonl --plain out/plain1k.jsonl
cargo build --release
.\target\release\pwaudit.exe --targets out\corpus1k.jsonl --dict out\demo.dict --preset full --budget-tries 5000000 --time-limit-ms 600000 --i-own-this "自建合成语料" --out out\audit.1k.jsonl
python -X utf8 scripts/pwaudit_replay.py out/audit.1k.jsonl --plain out/plain1k.jsonl
python -X utf8 scripts/pwaudit_compare.py out/audit.dict.jsonl out/audit.1k.jsonl
```

`out/demo.dict` 就是生成器里那 12 个词（一行一个）——词表与语料同源，这一点决定了下面所有读数的边界。

## 2. 读数

| 语料 | 预设 | 条数 | Cracked | NotWithinBudget | Unknown | 尝试总数 | 吞吐（单线程） | 墙钟 |
|---|---|---|---|---|---|---|---|---|
| corpus1k | `dict` | 1000 | 505 | 495 | 0 | 62,046 | 477,277/s | 130 ms |
| corpus1k | `full` | 1000 | 1000 | 0 | 0 | 55,968,483 | 2,879,482/s | 19,437 ms |
| pw_corpus | `basic` | 30 | 25 | 5 | 0 | 17,848 | 1,983,111/s | 9 ms |
| pw_corpus | `full` | 30 | 30 | 0 | 0 | 1,357,704 | 3,150,125/s | 431 ms |

1000 条 `full` 的单目标耗时：p50 = 17 ms，p90 = 36 ms；30 条 `full`：p50 = 15 ms，p90 = 29 ms。

`dict` 那行的 477k/s 不是哈希瓶颈（1000 条只花 6.2 万次尝试）——时间主要摊在进程启动和逐目标 IO 上，只作基线坐标，不作吞吐结论。

## 3. 判据逐条

**J1 三值纪律**：边界用例一条一条过。

| 输入 | 输出 | 结论 |
|---|---|---|
| `algo=bcrypt` | `unknown` / `reason=unsupported_kdf` | 慢哈希不冒充「破不了」 |
| `hash="zz"` | `unknown` / `reason=bad_input` | 坏输入不折成 False |
| 覆盖外口令 + `--budget-tries 0` | `not_within_budget` / `budget_hit=tries` | 预算耗尽只说「本次没找到」 |

未覆盖子项：字典被截断这条没实现——词表全量读入，不存在截断路径；等 M1 加词表上限时再补。

**J2 可复算**：同输入同参数重跑两次，台账 31 行（1 行 meta + 30 行目标）除 `elapsed_ms` 外**逐字段一致**（`rows=31 identical=True`）。注意：改参数（例如去掉 `--time-limit-ms`）会让 meta 里的 `budget_time_ms` 变化——那是参数差异，不是漂移。

**J3 命中率**：1000 条覆盖内 100%（判据线 ≥ 60%）。覆盖外样本 0 条，**这半条判据未测**，不能读作「覆盖外不命中」。

**J4 吞吐**：绝对值 2.88M tries/s 单线程（1000 条）、3.15M/s（30 条小样本，样本太小偏高）。同机没有 hashcat 基线，按判据标**不可比**，只留绝对读数。

**J5 隐私**：台账里 grep `password|admin|C:|\\|/home` 命中 0；每行只有 `found_sha256` 与 `length`，没有明文、没有用户名、没有来源字段、没有盘符路径。

**J6 护栏**：清单里放一条 `https://example.com/a` → 退出码 3；`--expect-sha256 deadbeef` 与清单实算不符 → 退出码 3；指纹相符 → 退出码 0；缺 `--i-own-this` → 退出码 2。

## 4. 负结果对照

设计 §4 预留了「规则不高于纯字典就按负结果入册」。本次不是负结果，但对照照样留档：

- `dict` 基线 505/1000（50.5%）→ `full` 1000/1000（100.0%），差 **+49.5pp**；
- 增量 495 条全部由 `rule:digits` 解释（`full` 归因：digits 495 / dict 175 / cap 171 / leet 159）；
- 「仅基线命中」0 条——规则没有拿掉任何字典本来能命中的目标。

## 5. 限制（读数不能越过的线）

- **语料与词表同源**：100% 只证明「这套规则覆盖到了这个语料」，不是口令强度结论，也不代表真实人群分布。
- **单线程**：`--jobs` 固定 1。并行会让 `tries` 计数随调度漂移，直接破坏 J2；确定性分片留到 M1。
- **内存预算未实现**：候选流式生成，峰值内存不随候选空间线性增长，`--max-ram-mb` 留到 M1 再引入。
- **不覆盖慢哈希**：bcrypt / scrypt / argon2 一律 `unknown`，成本模型与并行策略都没做。
- **无可比基线**：本机未装 hashcat，J4 只有绝对值。
