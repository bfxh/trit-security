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
| `docs/README.md` | 文档索引（每篇一行） |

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

M0 口令审计：**设计完成，实现未开始**。读数与负结果见 `docs/security/PWAUDIT-DESIGN.md` 的「未证栏」。
