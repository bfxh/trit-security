# Changelog

## [Unreleased]
### Added（毫秒预算调度 + Django/LDAP PBKDF2 外壳）

- 新增 `src/sched.rs` 与 `--budget-ms B`：静态等估计毫秒配额，快哈希用实测 `fast_try_ns`、慢哈希用 `kdf_calib.est_ms`，N 排除解析失败与 `--max-cost-ms` 闸掉的目标；配额 `floor((B/N)/c_t)` 再以 `--budget-tries` 封顶；耗尽记 `not_within_budget` + `budget_hit="ms"`；meta 增 `budget_ms` / `fast_try_ns`。
- PBKDF2 增 Django `pbkdf2_sha256$…` / `pbkdf2_sha1$…` 与 LDAP `{PBKDF2-SHA256|SHA512|SHA1|}` 外壳（内部仍落 `Scheme::Pbkdf2`）；`Scheme::parse` 族名归一（小写、`_`→`-`、去 `{}`）；`scripts/pwaudit_replay.py` 同步支持两种外壳。
- 新增 Django 4 条 / LDAP 4 条向量（passlib 生成、`hashlib.pbkdf2_hmac` 复核）与 `sched` 两条单测；测试 27 passed。
- 读数（`docs/results/M2-READINGS.md` §26–§27）：五种别名外壳 8 次尝试全命中、replay 5/5；混合语料 B=600 命中 0→9、B=2000 4→11；本仓二进制 seed1 B=600 复核 9 命中、replay 12/12。
- 边界：`$6$` 等其它 crypt(3) 变体仍 `Unknown`；`--budget-ms` 与 `--time-limit-ms` 同属运行时预算，不承诺 J2 逐字节复现。

### Added（PBKDF2-HMAC 接进慢哈希：passlib 三 ident）

- 新增 `src/kdf/pbkdf2.rs`：认 passlib 的 `$pbkdf2$`（HMAC-SHA1）、`$pbkdf2-sha256$`、`$pbkdf2-sha512$`；盐与标签是 adapted base64（标准字母表，`+` 写成 `.`，无填充）。
- `Scheme::Pbkdf2 { prf, rounds, salt, tag }`：判定走 `Scheme::matches` 唯一入口；成本单位 `rounds × 块数`；`params_json` = `{"family":"pbkdf2-sha256","rounds":N}`；`family` 为 `pbkdf2-sha1` / `pbkdf2-sha256` / `pbkdf2-sha512`，清单族列写 `pbkdf2` 也认。
- 标定：`kdf_calib` 多一个 `pbkdf2` 数组（sha1 / sha256 / sha512），每个 PRF 量 1000 轮的实例得 ns/轮。
- 参考向量六条由 passlib 生成、`hashlib.pbkdf2_hmac` 逐字节复核；另加成本单位、族名不匹配与形状拒绝用例。
- 读数（`docs/results/M2-READINGS.md` §25）：四条目标各 29 次尝试命中，估计/实测 1.00–1.10×（复跑三次同范围，方向偏保守）；25 000 轮 `--max-cost-ms 5` 记 `cost_over_cap`、`tries=0`。
- `scripts/pwaudit_replay.py` 认 `$pbkdf2…$`（`hashlib.pbkdf2_hmac` 重算）：四条合跑 `复核 4 条，失败 0 条`；改错明文立即 `[FAIL]`。
- 边界：Django 的 `pbkdf2_sha256$…`、LDAP 的 `{PBKDF2-SHA256}` 前缀、`$6$` 等其它 crypt(3) 变体仍 `Unknown`。

### Changed（date 权重进训练 + 日期块大小更正）

- `scripts/pwaudit_train.py` 新增 `date` 族（与 `src/date.rs` 同口径），同输入下其余 16 个权重与词频逐字复现；date 命中 56 → 权重 0.000256（§24）。
- 该权重下 `date` 排在 `d1` 之后（前面累计 2 249 650 条），200 万预算吃不到（定向集 0/852、400 目标逐条同不开日期块）；250 万才吃到 256/852。
- 更正 `date::count()` = 219 147（不是 182 062）；去重 182 623 个不同串，6 位 `DDMMYY` 重复 36 524 次；美式 MMDDYYYY 空间差为 219 147 → 292 196。

### Added（M3 日期块）

- 新增 `src/date.rs`：`DDMMYYYY` / `YYYYMMDD` / `DDMMYY` 三种排版，年份 1900–2099，按「1970–2009 先来」的层序；空间 219 147 条（后更正），`date::count()` 可复算。
- 规则文件新增 `dates = on|off`（`RuleSpec.dates`，默认关）；仓库带 `scripts/pwaudit_dates.rules`（basic + 日期块）。默认关，既有读数与 J7 不受影响。
- 三序统一由一个 `emit_globals` 铺全局块（日期、掩码），`Block::Date` 参与 `score` / `feature` 的块排序，`SCORE_KEYS` 加 `date`。
- 读数（`docs/results/M2-READINGS.md` §20）：定向集 852 条里真日期 281 条，0% → 91.1%，折算等权覆盖 +0.6pp；400 目标抽样看不见。代价：`class`/`rank` 里走不到，`score` 给权重时 p90 205 258 → 418 641。
- 美式 `MMDDYYYY` 试过：空间 +73k、命中不变，已回退。

### Changed（数字后缀层序：按公开频次排后缀）

- 新增 `src/digit_order.rs`：0–9 与 10–99 两层按 zxcvbn 训练片（前 20 000 条，按口令频次加权）降序排成常量表（`1` 77 399 次、`12` 3 617 次，`93`–`98` 为 0）。`score` / `feature` 走 `emit_block` 的数字块改用这张表，3 位以上仍升序；`rank` / `class` 的 `for_each_by_rank` 保持升序，读数逐位不变。
- 候选多重集合不变，`tables_are_complete_permutations` 与 J7 集合比对守住。
- 读数（`docs/results/M2-READINGS.md` §14，n=200 / seed 1）：`score` p75 56 509 → 38 880、p90 310 513 → 271 838，命中数 197 不变。代价：低频后缀更靠后，主流目标集中位由字典块决定、不动。

### Added（顺序评测底座 + 候选级特征打分 v1）

- 新增 `scripts/pwaudit_order_eval.py`：造「口令与词表同源」的合成语料（64 目标），seed 只打乱词表行序，按 `--order` 比 `tries` 的 median/p75/p90，输出逐 seed 稳定性。多 seed 极差证明 `class` 的顺序对词表行序几乎不敏感（15.5），`word` 则完全由词表顺序决定（3148）。
- 新增 `src/feature.rs` 与 `--order feature`：年份尾巴、常见数字尾巴、长短、大小写形态、重复串、leet 痕迹逐候选加分；先按 `rank` 铺一遍再排序，候选集合与 `class` 逐条相同（有测试守住 J7）。候选宽度上限 200 万，超了直接拒，不静默退回别的顺序。
- 读数（`docs/results/M2-READINGS.md` §11）：`word` 29.3k、`class`=`rank` 17.1k、`feature` 42.5k。**v1 反而更差**：加性打分把所有带年份的候选抬成一个 9600 条的块，破坏了块序的交错。v1 只留作对照，不作默认；v2 的前提是「尾巴序为主、词序为辅」且语料后缀分布按公开统计来定。

### Added（argon2 v=16 接进慢哈希）

- 新增 `src/kdf/argon2_phc.rs`：`$argon2*$v=16|v=19$...` 解析，`version(tag)` 只认 `v=16`(0x10) / `v=19`(0x13)，省略 `v=` 按 1.3，其它版本号一律 `unsupported_version`——不按 1.3 猜。
- `argon2::hash` / `fill_memory` 多带 `ver`：H_0 写 `ver.to_le_bytes()`，填充条件改成 `pass == 0 || ver != VERSION` 才覆盖。1.0 每一 pass 都覆盖写，1.3 只在 pass 0 覆盖、后续 XOR 旧值；`finalize` 与 `index_alpha` 两版共用。
- `Scheme::Argon2` 带 `version` 字段；`params_json` 只在非 1.3 时多吐 `"v":16`，1.3 的台账形状不变，旧台账可直接比对。
- 参考向量 4 条取 `argon2-cffi` 的 `hash_secret_raw(version=16)`（id/i/d、含一条 `t=3,p=2` 专挡「后续 pass 也算对」的退化）。
- 读数：`m=4096,t=2,p=1` 下 v16 实测 4.25 ms/次、`est_ms` 4.13（0.97×），v19 4.15 / 4.13（1.00×）；`pwaudit_replay.py` 无需改动即认 v=16，`复核 2 条，失败 0 条`。

### Added（crypt(3) 的 `$7$` 接进慢哈希）

- 新增 `src/kdf/crypt7.rs`：解析 `$7$<11 字符参数><盐>$<43 字符标签>`。三处与 PHC 不同，都按本机 `crypt(3)` 实测反推、再用 `hashlib.scrypt` 逐字节复核：参数与盐在同一字段；参数（`logN`+`r`+`p`）与标签是 6 bit 小端打包；**盐是明文字节，不做 base64**。
- `Scheme::parse` 多认一个前缀，归一成 `Scheme::Scrypt`；判定仍走 `Scheme::matches`，`cost_units` 仍是 `N·r·p`，`params_json` 形状不变。
- `scripts/pwaudit_replay.py` 同步认 `$7$`（用 `hashlib.scrypt` 重算标签），不再退化成 SKIP。
- 读数：两条目标各 61 次尝试命中，`elapsed_ms/tries` 实测 18.69 ms / 0.98 ms，`est_ms` 17.76 / 1.11 → 0.95× / 1.13×（`docs/results/M2-READINGS.md` §9）。
- 边界收窄：`docs/security/PWAUDIT-DESIGN.md` 与 `M2-READINGS.md` 的未证栏把 `$7$` 从「不做」挪到「已接」，剩下 argon2 v=16 与 PBKDF2 族。
### Fixed（argon2 的 ETA 标定：按 `m` 分档解「固定开销 + 单位成本」）

- 标定从 `src/kdf/mod.rs` 拆到 `src/kdf/calib.rs`。bcrypt / scrypt 仍是一个「ns/成本单位」，scrypt 的标定实例改成沿用目标自己的 `r`、`p`（`ln` 压到 12 以内）。
- argon2 不再用 `m=8` 的最小实例外推：对清单里每个 `m` 量 `t=1`、`t=2`，解 `T1=F+m·c`、`T2=F+2m·c`，`est_ms = F + m·t·c`；最多 4 档，超出取最近档，`T2 ≤ T1` 时退化成无固定开销。
- 台账 meta 的 `kdf_calib.argon2` 变成按 `m` 升序的数组（`{m,fixed_ms,ns}`）。
- 读数（`docs/results/M2-READINGS.md` §2–§5）：六条目标估/实测 0.88–1.03×（旧口径 argon2 高估 4.70× / 3.41×）；`--max-cost-ms 5` 从 2 命中变成 3 命中，不再误拒 4 MiB 的 argon2。
- 新增 `src/kdf/calib.rs` 的 5 条单测（档位精确命中、离网格取最近档、固定开销不按单位重复计、空表退化、meta JSON 形状）。


### Added（M2 慢哈希：bcrypt / scrypt / argon2 接进审计闭环）

- `src/kdf/`：零依赖 bcrypt、scrypt、argon2 d/i/id；PHC 串解析，参数只从清单读，族与串不符 / 参数越界一律 `Unknown`。
- 判定与成本分家：`matches()` 是唯一判定入口；`cost_units()` + 每族启动标定 → `est_ms`，只喂 ETA、`--max-cost-ms` 与内存预算。
- 新开关 `--max-cost-ms`；台账新增 `kdf` / `family` / `est_ms`，meta 新增 `max_cost_ms` / `kdf_calib`。
- `scripts/pwaudit_pi_tables.py`：用 Machin 公式整数定点重算 π，与 `blowfish_tables.rs` 的 1042 个常量逐字对账（带 `--self-test`）。
- `scripts/pwaudit_replay.py --targets`：慢哈希用另一套实现（pycryptodome / hashlib / argon2-cffi）重算 tag，缺库记 SKIP。
- 判据 J8–J10；读数见 `docs/results/M2-READINGS.md`（bcrypt 5→10 实测 31.8×、scrypt ln 10→14 16.7×、argon2 估计偏保守 3–5×）。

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

### Added（M1 第二步：确定性先验排序 `--order rank`）

- `--order word|class|rank`：`rank` 在 `class` 的单串变体之后，把尾巴按常见度分块重排——
  1/2/3 位数字 → 年份（新到旧）→ 符号类（`rule:symbol` / `rule:sep`）→ 四位数字 → 补零四位 → 掩码。
  仍然只换块的先后，候选多重集合与 `class` / `word` 完全相同。
- 读数：`classic` 1000 条 `full` 4,200,929 → 2,389,457（**1.76×**，对比 `word` 共 23.4×）；
  `wide` 1000 条 `preset wide` 439,038,961 → 166,204,313（**2.64×**）；p90 932 ms → 133 ms（2 线程）。
  两份语料的命中结果（`id` / `verdict` / `found_sha256` / `length`）逐条一致，replay 1000/1000 通过。
- `via` 归因会变：年份本来就被四位数字覆盖，`rank` 先到年份块，`classic` 168 条 / `wide` 74 条
  由 `rule:digits` 改标 `rule:year`；恢复的口令本身没变。J7 相应拆成「候选集合 + 命中结果」主判据与「归因可解释差异」附注。
- 单元测试 24 → 27（rank/class 集合比对、短尾巴优先、三组规格下的集合一致）。

### Added（M1 第三步：参数化打分排序 `--order score` + 多 seed 评测）

- `--order score --score <权重文件> [--freq <词频文件>]`：权重按块给出（16 个块键，`key = 非负浮点`），
  块按权重降序、块内词按频次降序；没有权重时退回 `rank` 的块序。未知块键 / 负数 / NaN 一律退出 2。
  实测空权重文件的尝试数与 `rank` 逐条相同，说明默认退化路径确定。
- `scripts/pwaudit_train.py`：从合成明文训练块权重（命中数 / 块大小 = 命中密度）与词频，产物只有排序参数。
- `scripts/pwaudit_seeds.py`：多 seed 生成 + 逐顺序跑台账 + J7 命中结果逐条比对；`class,rank,score` 可同批对照。
- 读数（n=300）：seed 1–10 `rank` 对 `class` 2.44–3.66×（中位 2.89×），10 个 seed 全部 300/300；
  seed 1–5 训练、6–10 留出：`score` 对 `class` 3.07–4.63×（中位 3.92×），对 `rank` 1.26–1.43×（中位 1.36×）。
  词频消融：不传 `--freq` 反而略好 1–3%，合成语料上词频无增益，默认不用。
- 台账 meta 增补 `score_sha256`、`freq_sha256`；同一参数重跑除 `elapsed_ms` 外逐字段一致。
- 单元测试 27 → 29（权重解析拒绝未知键/负数/NaN、score 集合与 `class` 相同且按权重优先）。
- `--preset` 报错文案补上 `wide`（此前漏写）。

### Changed

- `ROADMAP.md`：M1 第一步勾选；下一步（按候选打分）写明前置——先把评测语料换成词表更杂的数据。
- `docs/security/PWAUDIT-DESIGN.md`：判据加 J7（排序不增删候选）；未证栏写明 13.32× 只对合成语料成立。
- `docs/results/M0-READINGS.md`：补第 6 节（`--order class` 读数与三条口径说明）。
- M1 第二步落地后：`ROADMAP.md` 勾选 `rank`、`PWAUDIT-DESIGN.md` 补 `rank` 顺序与 J7 附注、`M0-READINGS.md` 补第 8 节。
