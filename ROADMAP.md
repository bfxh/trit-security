# ROADMAP

## M0 口令审计（已完成：多线程 + 外部规则表 + 内存预算）

判据见 [`docs/security/PWAUDIT-DESIGN.md`](docs/security/PWAUDIT-DESIGN.md) §4（J1–J7），
实测读数见 [`docs/results/M0-READINGS.md`](docs/results/M0-READINGS.md)。

- [x] `target.rs`：算法识别（md5 / sha1 / sha256 / sha512 / ntlm）+ 零依赖实现 + 已知向量自校验
- [x] `rules.rs`：字典 / 变异 / 掩码三件；预设 `--preset dict|basic|full`，另有外部规则文件 `--rules`
- [x] `main.rs`：预算四件（`--budget-tries` / `--time-limit-ms` / `--budget-ms` / `--max-ram-mb`）
      + `--jobs`（按目标分片）；预算耗尽收敛为 `NotWithinBudget`，`budget_hit` 写清是哪个预算先耗光
- [x] `metrics.rs`：吞吐 `tries/s`、单目标耗时 p50/p90、命中按规则归因
- [x] 台账 `pwaudit/1`（不落明文）+ `scripts/pwaudit_replay.py` 逐条复核 + `scripts/pwaudit_compare.py` 两份台账对照
- [x] J1–J6 全绿；负结果按口径入册（`dict` 50.5% → `full` 100%）
- [x] 掩码空间上界：默认 `--mask-max-space 10⁹`，非法掩码或超界退出 2，不悄悄截断

### 三件补做的口径（和设计不完全一样的地方）

| 设计里写了 | 实际做法 | 为什么 |
|---|---|---|
| 外部规则表 `rules.toml` | `--rules <path>`，行式 `key = value`（`variants` / `digit_max` / `years`） | 不引第三方 TOML 解析器，保持零依赖；未知键、未知变体、重复项、越界区间一律报错，不静默取默认 |
| `--jobs` 分片 | **按目标**分片：一个目标只由一个线程跑完，结果按输入顺序落台账 | 按候选分片会让 `tries` 随调度漂移、破坏 J2；按目标分片时每目标 `tries` 与单线程逐字节一致（已实测 1 线程 vs 4 线程台账相同） |
| `--max-ram-mb` | 运行前按「清单 + 词表 + 规则文件 + 每线程 1 MiB」估峰值，超限直接退出 3 | 候选流式生成，峰值不随候选空间涨；内存不够是运行级拒绝，不伪装成 `NotWithinBudget` |

## M1 候选排序

只在公开/合成语料上训练与评测；只对确定性规则已生成的候选做**排序**，不生成新候选、不接真实清单。

- [x] 第一步：确定性重排 `--order class`（规则类别铺开：字典变体 → 数字升序 → 年份降序 → 掩码）。
      候选集合与 `--order word` 完全相同（J7 双证），1000 条合成语料命中前猜测数 55.97M → 4.20M（13.32×）。
- [x] 前置：评测语料升级为 `wide`（184 词、12 风格、频率偏斜，`classic` 保留逐字节兼容）。
      `full` 在 wide 上只剩 832/1000，缺口精确落在 `sep_digit` / `symbol` / `digit4`；`--preset wide` 补上后 1000/1000，跑 classic 语料尝试数不变。
- [x] 第二步：确定性先验排序 `--order rank`（尾巴按常见度分块：1/2/3 位数字 → 年份 → 符号类 → 四位数字 → 补零四位 → 掩码）。
      仍是只换块序、候选多重集合不变（J7 集合比对 + 三组规格单测）；`classic` 4.20M → 2.39M（1.76×，对比 `word` 共 23.4×），
      `wide` 439.04M → 166.20M（2.64×）；命中结果逐条一致，`via` 在年份/四位数字重叠处改归因（168 / 74 条）。
- [x] 第三步：参数化打分排序 `--order score`（`--score <权重文件>` 必填，`--freq <词频文件>` 可选）。
      权重 = 块命中密度（在合成明文上训练），词频只换块内词的先后；两者都只重排候选，J7 集合与结果比对仍然成立。
      训练 seed 1–5、留出评测 seed 6–10（n=300）：对 `class` 3.07–4.63×（中位 3.92×），比 `rank` 再省 1.26–1.43×（中位 1.36×）。
      词频消融：不用词频略好 1–3%，说明这套合成语料上词频没有增益，默认不传。
- [x] 后阶层序：数字后缀按公开频次枚举（`src/digit_order.rs`，只改顺序、不增删候选）。
      0–9 与 10–99 两层按 zxcvbn 训练片加权次数降序；n=200 / seed 1 上 `score` p75 56 509 → 38 880、p90 310 513 → 271 838，命中数不变。
      代价：低频后缀更靠后。读数见 [`docs/results/M2-READINGS.md`](docs/results/M2-READINGS.md) §14。
- [ ] 下一步（未立项）：**候选级**特征打分（不只按块和词频，而是按长度、字符类别、年份区间等逐候选特征排序）。
      评测要用 wide + 多 seed，单 seed 的差异不能当结论。

## M2 慢哈希（bcrypt / scrypt / argon2）

- [x] `src/kdf/`：零依赖 bcrypt（Blowfish/Eksblowfish）、scrypt（PBKDF2+ROMix）、argon2 d/i/id（BLAKE2b 核）。
      清单一行从「算法 + 十六进制」扩成「方案」，PHC 串（`$2a$/$2b$/$2y$`、`$scrypt$ln=..`、`$argon2id$v=19$m=..`）由 `Scheme::parse` 解析，解析失败的错误串直接当台账 `reason`。
- [x] 判定与成本分家：`matches()` 只比字节；`cost_units()`（`2^cost` / `N·r·p` / `m·t`）+ 每族启动标定 → `est_ms`，只喂 ETA、`--max-cost-ms` 闸门与内存预算。
- [x] `--max-cost-ms N`（0=不设）：超限记 `Unknown(cost_over_cap)`、`tries=0`；`--max-ram-mb` 峰值估算加上每线程 KDF 峰值。
- [x] 台账新增 `kdf` / `family` / `est_ms`，meta 新增 `max_cost_ms` / `kdf_calib`；`scripts/pwaudit_replay.py --targets` 换一套实现重算 tag。
- [x] 判据 J8（成本口径与闸门）/ J9（慢哈希可复算）/ J10（PHC 参数不猜）；读数见 [`docs/results/M2-READINGS.md`](docs/results/M2-READINGS.md)。
- [x] argon2 的 ETA 标定改按 `m` 分档：每个 `m` 量 `t=1`/`t=2` 两点解「固定开销 + 单位成本」，六条目标估/实测收到 0.88–1.03×（`docs/results/M2-READINGS.md` §2–§3），`--max-cost-ms 5` 不再误拒 4 MiB argon2。
- [x] `$7$`（crypt(3) 的 scrypt）纳入能力面：参数与标签 6 bit 小端、盐不编码，四条向量由 libcrypt 生成并用 `hashlib.scrypt` 复核；两条目标 61 次尝试命中，估/实测 0.95× / 1.13×（`docs/results/M2-READINGS.md` §9）。
- [x] argon2 v=16（1.0）纳入能力面：与 1.3 只差 H_0 的版本字与「后续 pass 覆盖还是 XOR」，四条向量取自 `argon2-cffi` 的 `version=16`，`$argon2id$v=16$..` 与 `v=19` 并存，台账只在非 1.3 时多写 `"v":16`（`docs/results/M2-READINGS.md` §10）。
- [x] PBKDF2-HMAC 纳入能力面：passlib 三 ident（`$pbkdf2$` / `$pbkdf2-sha256$` / `$pbkdf2-sha512$`），盐与标签是 ab64（`.` 代替 `+`）；六条向量 passlib 生成 + `hashlib.pbkdf2_hmac` 复核；四条目标估计/实测 1.00–1.10×，`kdf_calib` 多 `pbkdf2` 三格（`docs/results/M2-READINGS.md` §25）。
- [x] PBKDF2 外壳补齐：Django `pbkdf2_sha256$…` / `pbkdf2_sha1$…`（原文盐、带填充标准 base64 标签）与 LDAP `{PBKDF2-SHA256|SHA512|SHA1|}`；五种外壳 8 次尝试全命中，replay 5/5（§26）。
- [x] 毫秒预算调度 `--budget-ms B`（`src/sched.rs`）：静态等估计毫秒配额 `floor((B/N)/c_t)`；4 慢 + 8 快混合 5 seed，B=600 命中 0→9、B=2000 4→11；快哈希核低估约 1.3×，剩余不重分配（§27）。
- [x] 顺序评测底座：`scripts/pwaudit_order_eval.py` 造 64 目标合成语料（口令与词表同源，必在候选空间），seed 只打乱词表行序，按 `--order` 比 `tries` 的 median/p75/p90；`word` 29.3k / `class`=`rank` 17.1k（`docs/results/M2-READINGS.md` §11）。
- [x] 候选级特征打分 v1（`--order feature`，`src/feature.rs`）：年份尾巴、常见数字尾巴、大小写形态、重复串等逐候选加分。**实测比 `class` 差**（median 42.5k vs 17.1k）——加性打分把「所有带年份的候选」抬成一个 9600 条的块，破坏了块序里「尾巴优先、词其次」的交错。结论：v1 只作为可复现的对照，不作默认；v2 必须保持交错。
- [x] 候选级排序 v2：全量序列整轮只算一次、所有目标共用（`rules::feature_order` + `Arc`），闸门收进 `order()`、上限抬到 800 万。wide 预设实测 2.0s / 416MB，1 目标与 30 目标、jobs 1/2/8 都相同；tries 与 v1 逐位一致（`docs/results/M2-READINGS.md` §12）。
- [x] 打分 v3 的评测口径：在公开口令频次表（zxcvbn 47k）+ 公开词表（google 20k）上评测，训练/留出切开。结论——`rank` 相对 `word` 34×（中位 18.2k vs 623k）；`score` 中位持平但 p75 3.0×（59.0k vs 176.5k），收益全在数字后缀块（`rule:digits` 170 目标 178k → 59k），字典块本来就排最前；`feature` 93×，第二次判负；按块词频与全局词频无差别（`docs/results/M2-READINGS.md` §13）。
- [x] 词序/裁剪判负（`docs/results/M2-READINGS.md` §15）：同规模只把口令词提前，中位 18 280 → 18 667（变差）；
      裁到 15 000 词 −55 命中换 −16% 中位、10 000 词 −98 命中换 −40% 中位。不采用裁剪词表，默认仍是全量 19 404 词。
- [x] 覆盖率的账（`docs/results/M2-READINGS.md` §16）：未覆盖 31 371 条里词表外单词 53.1%、词+词 21.8%、字母数字混合 16.3%。
      并入 zxcvbn 公开频率表得到 173 050 词，静态覆盖 24.8% → 52.2%，但空间涨到 18.5M，固定 200 万预算下命中 396 → 338、p75 差 4.4×；拼词 K=2 000/5 000/19 404 分别 4M/25M/376M 候选。加词判负。
- [x] 预算内覆盖率：`scripts/pwaudit_coverage.py` 从留出片等权抽目标（不在空间里的也算没命中），按多个预算各跑一遍。
      读数（`docs/results/M2-READINGS.md` §17）：公开 20k 24.0% → 并入 zxcvbn 公开表（173 050 词）52.0%，200 万预算即吃到，天花板是词表不是预算；
      代价是同一份 400 目标命中 396 → 338、p75 4.4×。
- [x] 拼词规则判负（`docs/results/M2-READINGS.md` §18）：K=200/500 时整体命中率 25.0%/22.0%（对照 24.0%），纯词+词口令 2.0%/6.0%；
      要覆盖多数词+词得 K≈5 000（25M 空间），200 万预算吃不到。拼词是拿尾部目标换词+词目标，暂不立项。
- [x] 覆盖优先词典（`docs/results/M2-READINGS.md` §19）：`scripts/pwaudit_dict.py` 三段拼接（词干频次 → 主词表 → 公开补充表），
      173 050 词、dict_sha256 `0f6cc043…`；basic + 200 万预算下命中 52.0%。不做成新 preset——`--dict` 换词表即可，规则没动。
- [x] M3 第一步：日期块（§20）。`dates = on` 打开，三种排版；281 条真日期口令 0% → 91.1%，折 +0.6pp；`class`/`rank` 走不到，只有 `score` 给权重才吃得到。
- [x] 键盘走位：量完判负（194 条候选命中 0，§21），不新增块
- [x] 词+词成本墙量完（§22）：K=1 414 只换 0.72pp，汇率 2.4 万条/pp，200 万预算天花板 ~50%
- [x] 预算口径补齐（§23）：200 万是每目标上限，全体共用时覆盖 2%
- [x] date 权重进训练（§24）：按密度训出 0.000256，排在 `d1` 之后，200 万吃不到；手调 `0.01` 才吃得到且 p90 翻倍；块大小更正为 219 147
- [ ] 下一段：规则生成路线到此为止；覆盖率数字引用时须带口径（每目标 / 全体共用）

## 回灌主仓

M0 定稿后，按 `bfxh/trit` 的门禁回灌：`module_budget` 登记、`doc_pointers` 索引、
CHANGELOG 在 `## [Unreleased]` 后追加、文档正文不写盘符路径。

## 边界（不变）

- 不碰在线：无网络栈，不做爆破 / 撞库 / 喷洒。
- 不取凭据：不读 SAM / LSASS / 浏览器库 / NTFS，不抓内存。
- 不针对第三方：清单必须带 `--i-own-this` 授权声明，声明文本与清单 `sha256` 一起进台账；缺声明或对不上不跑。
- 不做攻击反制、不做真人定位（沿用主仓 `WSP-SHIELD` / `SECURITY-RE`）。
