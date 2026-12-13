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

### Added（M1 第一步：确定性重排 + 掩码空间上界）

- `--order word|class`：`class` 按规则类别铺开（字典变体 → 数字升序 → 年份降序 → 掩码），
  只重排、不增删候选（J7：候选集合比对 + 台账命中语义逐条一致）。
  1000 条合成语料命中前猜测数 55,968,483 → 4,200,929（**13.32×**），单线程墙钟 20.18 s → 1.87 s。
- 掩码空间上界：`--mask-max-space`（默认 10⁹），非法掩码或超界退出 2，不悄悄截断。
- 台账 meta 增补 `order`、`mask_max_space`。
- 单元测试 19 → 22（两种顺序候选集合一致、类别铺开顺序、年份降序）。

### Added（评测语料 v2：wide 口径 + 三个展开变体）

- `scripts/pwaudit_corpus.py` 新增 `--profile classic|wide`：`classic` 与旧语料逐字节兼容（同 seed 1000 条明文完全一致）；
  `wide` 用 184 个通用词、12 种风格、`--skew` 频率偏斜，并可 `--dict-out` 直接产出配套词表。
- `--preset wide`：在 `full` 上挂 `rule:symbol`（词+符号）、`rule:sep`（词+符号+数字）、`rule:pad4`（词+补零四位），
  每个展开变体有 `width()` 定宽、`per_word()` 计入总数，规则文件也认这三个名字。
- 读数：`full` 在 wide 语料 832/1000，缺口 = `sep_digit` 91 + `symbol` 69 + `digit4` 8；`wide` 预设 1000/1000，
  且跑 classic 语料时尝试数与 `full` 完全相同（4,200,929）——加规则没让简单目标变贵。
- 单元测试 22 → 24（wide 预设计数、展开变体族计数）。

### Changed

- `ROADMAP.md`：M1 第一步勾选；下一步（按候选打分）写明前置——先把评测语料换成词表更杂的数据。
- `docs/security/PWAUDIT-DESIGN.md`：判据加 J7（排序不增删候选）；未证栏写明 13.32× 只对合成语料成立。
- `docs/results/M0-READINGS.md`：补第 6 节（`--order class` 读数与三条口径说明）。
