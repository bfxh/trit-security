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

### Changed

- `ROADMAP.md`：M0 六项勾选完成；`rules.toml`、`--jobs`、`--max-ram-mb` 三项写明未做理由。
