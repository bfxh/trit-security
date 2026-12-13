# trit-security

> 三值安全线：把「像不像攻击 / 能不能还原」做成可复算的判定，而不是一个分数。

## 是什么

本仓是三值安全线的**文档与增量模块**落地处，与主仓 [`bfxh/trit`](https://github.com/bfxh/trit) 同源：

- 既有实证留在主仓：`crates/trit-re`（逆向/样本）、`trit-procscan`（端点）、`trit-redteam`（红队）、
  `trit-immune`（供应链免疫）、`crates/trit-wspace/examples/`（DDoS 盾、spam/dga 红队、row_guard、adaptive_defense）。
- 本仓只放**跨仓的安全线文档 + 新模块**，不复制主仓资产。主仓负责存量，本仓负责增量。

## 目录

| 路径 | 内容 |
|---|---|
| `ROADMAP.md` | M0 实现清单、M1 前置条件与回灌门禁 |
| `docs/security/PWAUDIT-DESIGN.md` | 口令审计 M0：设计与判据 |
| `docs/results/M0-READINGS.md` | M0 实测读数与负结果对照 |
| `docs/README.md` | 文档索引（每篇一行） |
| `src/` | `pwaudit` 实现：`target` / `rules` / `metrics` / `main`，零外部依赖 |
| `scripts/` | 合成语料生成、台账复核、两份台账对照 |

## 三条边界（写进判据，不靠自觉）

1. **不碰在线**：没有网络栈。输入里出现 URL / host / 端口形态直接报错退出，不做爆破、撞库、喷洒。
2. **不取凭据**：不读 SAM / LSASS / 浏览器口令库 / NTFS，不抓内存。输入只能是使用者自己给出的哈希清单。
3. **不针对第三方**：清单必须带 `--i-own-this` 授权声明，声明文本与清单 `sha256` 一起进台账；缺声明或对不上不跑。

## 三值口径

| 值 | 含义 | 不许写成 |
|---|---|---|
| `Cracked` | 预算内找到候选使 `H(候选) == 目标` | 「口令弱」（命中只说明规则覆盖到，不说明强度分布） |
| `NotWithinBudget` | 预算耗尽、搜索按计划走完 | 「强口令」「破不了」 |
| `Unknown` | 算法/参数不支持、输入坏、字典截断、没给预算 | 静默跳过，或折成 False |

`NotWithinBudget` 只承诺「本次预算内没找到」；`Unknown` 不许被下游折成 False。

## 与主仓的关系

- 新增判据若要回灌主仓，按主仓门禁走：`module_budget` 登记、`doc_pointers` 索引、
  CHANGELOG 在 `## [Unreleased]` 后追加、文档正文不写盘符路径。
- 主仓已立的边界（不做攻击反制、不做真人定位）在本仓继续有效。

## 状态

M0 口令审计：**实现完成（多线程 + 外部规则表 + 内存预算）**。M1 前两步已落地：`--order class`（按规则类别铺开）与 `--order rank`（按尾巴常见度分块：1/2/3 位数字 → 年份 → 符号类 → 四位数字 → 补零四位）。评测语料用 `classic` / `wide` 双口径。27 个单元测试，J1–J7 全绿。

1000 条 `classic` 合成语料 `full`：单线程 2.77M tries/s、4 线程 9.98M tries/s（3.60×）；命中前猜测数 `word` 55.97M → `class` 4.20M（**13.3×**）→ `rank` 2.39M（**23.4×**）。
184 词 `wide` 语料上 `full` 只剩 832/1000，缺口精确落在三类尾巴（符号后缀 69、符号+数字 91、补零四位 8）；`--preset wide` 补上后 1000/1000；同一语料 `class` 439.04M → `rank` 166.20M（**2.64×**）。`rank` 只换块的先后，候选多重集合不变（J7），差异只在 `via` 归因（年份本就能被四位数字覆盖，168 / 74 条从 `rule:digits` 改标 `rule:year`）。

读数见 [`docs/results/M0-READINGS.md`](docs/results/M0-READINGS.md)，取舍写在 [`ROADMAP.md`](ROADMAP.md)。

## 快速上手

```powershell
cargo build --release
python -X utf8 scripts/pwaudit_corpus.py --profile wide --n 1000 --out out\wide.hashes.jsonl --plain out\wide.plain.jsonl --dict-out out\wide.dict
.\target\release\pwaudit.exe --targets out\wide.hashes.jsonl --dict out\wide.dict --preset wide --order class --jobs 4 --budget-tries 5000000 --i-own-this "自建合成语料" --out out\wide.audit.jsonl
python -X utf8 scripts/pwaudit_replay.py out\wide.audit.jsonl --plain out\wide.plain.jsonl
```

规则也可以外置：`--rules out\rules.full.conf`（行式 `variants` / `digit_max` / `years`，见 `src/rules.rs` 的 `RuleSpec::parse`）。掩码默认空间上限 10⁹，超界拒绝，`--mask-max-space` 可显式放宽。

`--i-own-this` 必填；清单里出现 URL / host 形态直接退出 3；台账只落命中候选的 `sha256` 与长度，不落明文。
