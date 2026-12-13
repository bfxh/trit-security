# ROADMAP

## M0 口令审计（进行中）

判据见 [`docs/security/PWAUDIT-DESIGN.md`](docs/security/PWAUDIT-DESIGN.md) §4（J1–J6），
本清单只列可勾选的实现项，口径以文档为准。

- [ ] `target.rs`：算法识别（md5 / sha1 / sha256 / sha512 / ntlm）+ 零依赖实现 + NIST 向量自校验
- [ ] `rules.rs`：字典 / 变异 / 掩码三件，规则表 `rules.toml` + 逐条单测
- [ ] `main.rs`：预算三件（tries / time / ram）+ `--jobs` 分片 + 收敛为 `NotWithinBudget`
- [ ] `metrics.rs`：吞吐 `tries/s`、单目标耗时 p50/p90、规则贡献度
- [ ] 台账 `pwaudit/1`（不落明文）+ `scripts/pwaudit_replay.py` 逐条复核
- [ ] J1–J6 全绿；负结果按口径入册

## M1 候选排序（未立项）

只在公开/合成语料上训练与评测；只对确定性规则已生成的候选做**排序**，不生成新候选、不接真实清单。
是否立项取决于 M0 的 J3/J4 读数。

## 回灌主仓

M0 定稿后，按 `bfxh/trit` 的门禁回灌：`module_budget` 登记、`doc_pointers` 索引、
CHANGELOG 在 `## [Unreleased]` 后追加、文档正文不写盘符路径。

## 边界（不变）

- 不碰在线：无网络栈，不做爆破 / 撞库 / 喷洒。
- 不取凭据：不读 SAM / LSASS / 浏览器库 / NTFS，不抓内存。
- 不针对第三方：清单必须带 `--i-own-this` 授权声明并与清单 `sha256` 对得上。
- 不做攻击反制、不做真人定位（沿用主仓 `WSP-SHIELD` / `SECURITY-RE`）。
