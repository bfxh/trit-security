# ROADMAP

## M0 口令审计（已完成，单线程版）

判据见 [`docs/security/PWAUDIT-DESIGN.md`](docs/security/PWAUDIT-DESIGN.md) §4（J1–J6），
实测读数见 [`docs/results/M0-READINGS.md`](docs/results/M0-READINGS.md)。

- [x] `target.rs`：算法识别（md5 / sha1 / sha256 / sha512 / ntlm）+ 零依赖实现 + 已知向量自校验
- [x] `rules.rs`：字典 / 变异 / 掩码三件；预设 `--preset dict|basic|full` + 逐条单测
- [x] `main.rs`：预算 `--budget-tries` / `--time-limit-ms` 收敛为 `NotWithinBudget`，`budget_hit` 写清是哪个预算先耗光
- [x] `metrics.rs`：吞吐 `tries/s`、单目标耗时 p50/p90、命中按规则归因
- [x] 台账 `pwaudit/1`（不落明文）+ `scripts/pwaudit_replay.py` 逐条复核 + `scripts/pwaudit_compare.py` 两份台账对照
- [x] J1–J6 全绿；负结果按口径入册（`dict` 50.5% → `full` 100%）

### 明确没做的三件（连同理由）

| 设计里写了 | M0 实际 | 为什么 |
|---|---|---|
| 外部规则表 `rules.toml` | 预设写在 `src/rules.rs`，逐条单测 | 外部规则表会多一个「规则注入」面；M0 先把判据跑通，规则集定死在代码里 |
| `--jobs` 分片 | 固定单线程 | 并行会让 `tries` 随调度漂移，直接破坏 J2 的「逐字节复算」；要做得先设计确定性分片，留 M1 |
| `--max-ram-mb` | 未实现 | 候选流式生成，峰值内存不随候选空间线性增长；M0 没有需要设上限的缓冲，等 M1 引入批量预生成再补 |

## M1 候选排序（未立项）

只在公开/合成语料上训练与评测；只对确定性规则已生成的候选做**排序**，不生成新候选、不接真实清单。
是否立项取决于 M0 的 J3/J4 读数（现有读数：覆盖内 100%、2.88M tries/s 单线程、无可比基线）。

前置：先补 M0 的三件欠账（确定性分片的 `--jobs`、内存预算、规则表），否则 M1 的读数没法与 M0 对齐。

## 回灌主仓

M0 定稿后，按 `bfxh/trit` 的门禁回灌：`module_budget` 登记、`doc_pointers` 索引、
CHANGELOG 在 `## [Unreleased]` 后追加、文档正文不写盘符路径。

## 边界（不变）

- 不碰在线：无网络栈，不做爆破 / 撞库 / 喷洒。
- 不取凭据：不读 SAM / LSASS / 浏览器库 / NTFS，不抓内存。
- 不针对第三方：清单必须带 `--i-own-this` 授权声明，声明文本与清单 `sha256` 一起进台账；缺声明或对不上不跑。
- 不做攻击反制、不做真人定位（沿用主仓 `WSP-SHIELD` / `SECURITY-RE`）。
