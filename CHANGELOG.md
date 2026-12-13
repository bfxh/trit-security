# Changelog

## [Unreleased]

### Added（仓库建立——三值安全线的文档与增量模块）

- 建仓 `bfxh/trit-security`：三值安全线的文档与增量模块落地处，存量资产仍留在 `bfxh/trit`。
- `docs/security/PWAUDIT-DESIGN.md`：口令审计 M0 设计与判据——边界三条、三值口径、
  `crates/pwaudit/` 模块划分、J1–J6 判据与负结果留档口径。
- `docs/README.md`：文档索引。

### Added（M0 单线程实现）

- `src/`：零依赖 `pwaudit`——`target`（md5 / sha1 / sha256 / sha512 / ntlm，按长度 + 自校验识别）、
  `rules`（字典 / 变异 / 掩码，预设 `dict|basic|full`）、`metrics`（tries/s、p50/p90、规则归因）、
  `main`（CLI、预算收敛、台账、三值判定、J6 护栏）。14 个单元测试。
- `scripts/`：`pwaudit_corpus.py`（合成语料）、`pwaudit_replay.py`（台账逐条复核）、
  `pwaudit_compare.py`（两份台账对照）。
- `docs/results/M0-READINGS.md`：1000 条合成语料读数、J1–J6 逐条证据、纯字典 vs 规则的对照。

### Added（M0.1：补做并行 / 外部规则文件 / 内存预算）

- `--jobs N`：按**目标**分片。一个目标只由一个线程处理，结果按输入顺序落台账；
  1 线程与 4 线程的目标行逐字段一致（`tries` 不漂移），1000 条 20.18 s → 5.61 s（3.60×）。
- `--rules <path>`：外部规则文件，行式 `key = value`（`variants` / `digit_max` / `years`），
  刻意不引 TOML 解析器以保持零依赖；未知键、未知变体、重复变体、越界区间报错退出 2。
  用规则文件复刻 `full` 预设，台账目标行与预设完全一致。
- `--max-ram-mb`：运行前按「清单 + 词表 + 规则文件 + 每线程 1 MiB」估峰值，超限退出 3，
  不把内存不足伪装成 `NotWithinBudget`。
- 台账 meta 增补 `rules_sha256`、`max_ram_mb`，`jobs` 记实际线程数。
- 单元测试 14 → 19（规则文件解析、默认值、非法输入拒绝、自定义规则生成顺序）。

### Changed

- `ROADMAP.md`：M0 六项全部勾选；补做三项的口径与理由（目标级并行 vs 候选级并行的取舍）写进表里。
- `docs/results/M0-READINGS.md`：补 M0.1 读数与「1 线程 vs 4 线程台账一致」的复核。
