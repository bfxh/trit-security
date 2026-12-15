# M2 实测读数（慢哈希：bcrypt / scrypt / argon2）

机器：Linux x86_64，release（`opt-level=3`、`lto=true`、`codegen-units=1`），单线程。
所有数字都能用下面给的命令重跑；夹具在 `/tmp/m2`（脚本见文末，不入库）。

## 1. 参考向量：三族各对一份独立 ground truth

```bash
cargo test
# lib 29 passed / bin 9 passed
```

`src/kdf/tests.rs` 的参考值全部由 Python 侧算出（`pycryptodome` 的 bcrypt、`hashlib.scrypt`、`argon2-cffi`），不是从论文手抄：

- bcrypt：`$2a$` 完整串（盐编码 22 字符、tag 31 字符的边界）；`""` + 盐 `0123456789abcdef`、cost=5 → `$2a$05$KBCwKxOzLha2MUDgW0PjXe5A819FM2u.ZNmtjRaeljSIQmQ.kt98C`；
- scrypt：RFC 7914 §12 三条向量（`""/""` N=16,r=1,p=1；`password/NaCl` N=1024,r=8,p=16；`pleaseletmein/SodiumChloride` N=16384,r=8,p=1）；
- argon2：`d/i/id` 三变体同参数（`m=65536,t=2,p=1`）；
- BLAKE2b：`abc`、空串（32 字节）、`x`×200（48 字节）。

Blowfish 的 `P/S` 表不是手抄的：

```bash
python3 scripts/pwaudit_pi_tables.py --self-test
# OK 1042 个字与 π 的十六进制展开逐字相同
# self-test OK
```

脚本用 Machin 公式做整数定点运算重算 π，再与 `src/kdf/blowfish_tables.rs` 逐字对账；自测里包含「改一位必须被发现」的反证。

## 2. 标定：每族一个系数，argon2 一组「固定开销 + 单位成本」

bcrypt / scrypt 跑两次标定实例取较快值，得到「每成本单位的纳秒数」；argon2 对每个 `m` 档量 `t=1`、`t=2` 两个点，解出 `F`（每次调用的固定毫秒）与 `c`（每单位纳秒），`est_ms = F + m·t·c`。本轮机器（Windows 本机，release，单线程）：

| 族 | `kdf_calib` |
|---|---|
| bcrypt | 39,350 ns/单位（单位 = `2^cost`） |
| scrypt | 132.9 ns/单位（单位 = `N·r·p`，标定实例沿用目标的 `r`、`p`） |
| argon2 `m=4096` | `F` 1.13 ms，`c` 275.9 ns/单位 |
| argon2 `m=65536` | `F` 16.68 ms，`c` 387.9 ns/单位（`F` 就是每调用要摊的 64 MiB 清零） |

标定值机器相关，换机器就变；只用于 ETA 与闸门，不参与判定。

## 3. 单次猜测耗时：估计 vs 实测

清单 6 条（bcrypt cost 5/10、scrypt ln=10/14、argon2id 4 MiB/t=2、argon2id 64 MiB/t=3），词表 64 词、口令在最后，默认变体展开后每目标 442 次尝试；实测口径 = 台账 `elapsed_ms / tries`：

| 目标 | 参数 | 实测 ms/次 | `est_ms` | 估计/实测 |
|---|---|---|---|---|
| bcrypt5 | cost=5 | 1.24 | 1.26 | 1.01× |
| bcrypt10 | cost=10 | 39.20 | 40.29 | 1.03× |
| scrypt_ln10 | N=1024,r=8,p=1 | 1.24 | 1.09 | 0.88× |
| scrypt_ln14 | N=16384,r=8,p=1 | 19.51 | 17.42 | 0.89× |
| argon2id_4m | m=4096,t=2,p=1 | 3.50 | 3.39 | 0.97× |
| argon2id_64m | m=65536,t=3,p=1 | 104.21 | 92.94 | 0.89× |

读法：六条都在 **0.88–1.03×**。旧口径（用 `m=8` 的最小实例外推）对 argon2 高估 3–5×，因为固定开销全摊在单个单位上；改成按 `m` 分档解两个点后，4 MiB 一侧误差 3%、64 MiB 一侧 11%，方向从「系统性保守」变成「大 `m` 略偏乐观」。scrypt 的 0.88–0.89× 是同一类残差：`ln=10/14` 的访存代价比标定实例略重。

## 4. 成本伸缩是否跟参数同向

- bcrypt cost 5 → 10：实测 31.6×（`2^5=32`）。
- scrypt ln 10 → 14：实测 15.7×（`2^4=16`）。
- argon2 4 MiB,t=2 → 64 MiB,t=3：成本单位 24×，实测 29.8× ——单位变贵，大 `m` 的缓存/带宽代价上来了。**这正是不做跨族强度结论的原因**。

## 5. 成本闸门 `--max-cost-ms`

同一份 6 条清单，只改闸门：

| `--max-cost-ms` | cracked | unknown | 说明 |
|---|---|---|---|
| 0（不设） | 6 | 0 | 2,652 次尝试、74.7 s，p50 8.6 s / p90 46.1 s |
| 5 | 3 | 3 | 通过：bcrypt5（1.26 ms）、scrypt_ln10（1.09 ms）、argon2id_4m（3.39 ms）；拒绝：bcrypt10 / scrypt_ln14 / argon2id_64m；1326 次尝试、2.6 s |
| 1 | 0 | 6 | 全拒，`tries=0`、`reason=cost_over_cap`，进程正常退出 |

旧口径下 `cap=5` 会把 argon2id_4m（当时估计 19.3 ms、实测 4.1 ms）误拒；现在是 3 命中 / 3 拒，被拒的三条估计值分别是 40.3 / 17.4 / 92.9 ms，都真的超闸门。闸门错的方向仍然只在「估计偏差」这一层，最坏是 64 MiB 一侧 11% 的偏乐观。

## 6. 复核：换一套实现重算

```bash
python3 scripts/pwaudit_replay.py /tmp/m2/sec.1.jsonl --plain /tmp/m2/slow.plain.jsonl --targets /tmp/m2/slow.tsv
# 复核 6 条，失败 0 条
```

反向：把明文文件里的口令改一个字符（`zebra-42 → zebra-43`），同一份台账立刻判红：

```
[FAIL] argon2id_64m: found_sha256 不匹配
[FAIL] argon2id_64m: 慢哈希重算不符（argon2id）
复核 6 条，失败 12 条
```

即「台账说命中」必须同时过两道：候选的 `sha256` 对得上，且另一套 KDF 实现重算出的 tag 对得上。缺库记 SKIP，不算通过。

## 7. 边界

- 标定是单进程、本机 release；容器限频、热降频、异构核都会让 `est_ms` 漂。同一份夹具在云主机（Linux）上比这台 Windows 慢 30–40%，`kdf_calib` 也随之变化，所以两根数字不能混用。
- 认的串：PHC 形式的 bcrypt / scrypt / argon2（`v=16` 与 `v=19`，省略 `v=` 按 1.3）+ crypt(3) 的 `$7$`；PBKDF2 族与其它 crypt(3) 变体遇到即 `Unknown`。
- 慢哈希没有候选级并行；`--jobs` 只按目标分片。
- 跨族不做强度比较：`2^cost`、`N·r·p`、`m·t` 是三个不同量纲的工作量。

## 8. 夹具怎么造（可复算）

```python
# 口令 zebra-42；词表 63 个干扰词 + 口令本身
bcrypt(pw, 5, b"0123456789abcdef")                      # pycryptodome
hashlib.scrypt(pw, salt=b"NaCl", n=1024, r=8, p=1, dklen=32)
argon2.low_level.hash_secret_raw(pw, b"somesalt", time_cost=2, memory_cost=4096,
                                 parallelism=1, hash_len=32, type=Type.ID)
# 再按 PHC 串拼成 targets.tsv，明文写进 slow.plain.jsonl（只用于本机对账，不入库）
```

## 9. `$7$`：crypt(3) 的 scrypt，盐不编码

PHC 那套用 base64 解盐；`$7$` 不是。四条参考向量由本机 libcrypt 的 `crypt(3)` 生成、`hashlib.scrypt` 逐字节复核：

| 串 | 口令 | 参数 |
|---|---|---|
| `$7$C6..../....SodiumChloride$6OIeehEnzbyu949sLkdyNyp6EorTTZ52ToM3ucR5RK7` | `password` | `ln=14, r=8, p=1` |
| `$7$82....0....abcdefgh$3Mgds0Us/SiH31v7LG2/rZJEiYmoHsT7IkRybiLxWD6` | `password` | `ln=10, r=4, p=2` |
| `$7$A6..../....saltsalt$QcoLVJSzJJA35.oEK3LhYDr1nyXCKZ98kSoDgX85oFC` | `password` | `ln=12, r=8, p=1` |
| `$7$66..../....Q.2/abcd$JXQ.DONITVH4NtoH066pDYLCN2XqIYdB6Eso88ZNy.B` | `zebra-42` | `ln=8, r=8, p=1` |

三处和 PHC 不一样，任一处按 PHC 猜都解不出东西：

1. **字段切分**：参数与盐在同一字段（`$7$<11 字符参数><盐>$<标签>`），中间没有 `$`。
2. **位序**：参数（1 字符 `logN` + 5 字符 `r` + 5 字符 `p`）与 32 字节标签都是 6 bit **小端**打包，字母表 `./0-9A-Za-z`。
3. **盐不编码**：盐字段就是明文字节（`SodiumChloride` 就是这 14 个字符本身）。

读数（本机 release、单线程、61 次尝试命中）：

| 目标 | 参数 | 实测 ms/次 | `est_ms` | 估计/实测 |
|---|---|---|---|---|
| `$7$` ln=14,r=8,p=1 | 16 MiB | 18.69 | 17.76 | 0.95× |
| `$7$` ln=10,r=4,p=2 | 4 MiB | 0.98 | 1.11 | 1.13× |

复核：`scripts/pwaudit_replay.py` 认 `$7$`，用 `hashlib.scrypt` 重算后比标签；这两条实测 `复核 2 条，失败 0 条`，不再是 SKIP。

## 10. argon2 v=16（1.0）：只差两处

1.0 与 1.3 的差别，翻了 `phc-winner-argon2` 的 `src/ref.c` / `src/core.c` 逐条对：

1. **H_0 里的版本字**：1.0 写 `0x10`，1.3 写 `0x13`；
2. **内存填充语义**：`fill_segment` 在 `version == 0x10` 时**每个 pass 都覆盖写**（`with_xor = 0`），1.3 只在 `pass > 0` 时 XOR 旧值。

`finalize`（跨 lane 最后一块 XOR）与 `index_alpha` 与版本无关，两版共用——所以不用重写核，只改 H_0 的版本字与 XOR 条件。

四条向量由 `argon2-cffi` 的 `hash_secret_raw(..., version=16)` 生成，`hash` 逐条对上：

| variant | t | m | p | 标签 |
|---|---|---|---|---|
| id | 2 | 64 | 1 | `e270c282aaa2fcc62f3d4ad4abc65f554ac5b68e37897616eebcb271ab54ce82` |
| id | 3 | 256 | 2 | `318358eb20cdc1769b29e6bbaa7c8f00146585a07588e308164c7b477a377f9a` |
| i | 2 | 64 | 1 | `061db5fde247f18043ca28f6af334c14127194d8d9397800f139951faa8c667a` |
| d | 2 | 64 | 1 | `80b10fd42c620bac682749ec9096317a7aa709a8a02af830a13f8d94c4c09dc2` |

`t=3,p=2` 那条是专门用来挡「后续 pass 也 XOR」的退化的：按 1.3 算同一组参数会得到另一份标签。

读数（本机 release、单线程、`m=4096,t=2,p=1`、61 次尝试命中）：

| 串 | 实测 ms/次 | `est_ms` | 估计/实测 |
|---|---|---|---|
| `$argon2id$v=16$m=4096,t=2,p=1$..` | 4.25 | 4.13 | 0.97× |
| `$argon2id$v=19$m=4096,t=2,p=1$..` | 4.15 | 4.13 | 1.00× |

台账：1.0 的 `kdf` 多一个 `"v":16`，1.3 形状不变。复核：`pwaudit_replay.py` 的 argon2 分支走 `argon2-cffi` 的 `PasswordHasher().verify`，本来就认 `v=16`，无需改动，`复核 2 条，失败 0 条`。

## 11. 顺序评测：wide 语料 × 多 seed

语料是合成的，但**口令与词表同源**：64 个目标的口令都取自同一份 48 词词表（原词加 0–999 数字 / 1950–2009 年份 / 首字母大写 / 全大写），所以口令一定落在候选空间里，`tries` 只反映「排到第几位」。seed 只打乱词表行序，目标集合跨 seed 不变——差异不来自换目标，而来自同一目标被排到第几位。词表 48 词、规则 = `dict/lower/cap/upper/leet` + 数字 0–999 + 年份 1900–2099，候选空间每目标 57840 条，预算 200000 次。

| 顺序 | n | median | p75 | p90 | mean | 逐 seed median 极差 |
|---|---|---|---|---|---|---|
| `word` | 320 | 29318.5 | 43983 | 51819 | 29140.9 | 3147.5 |
| `class` | 320 | 17076.5 | 37477 | 53700 | 20881.6 | 15.5 |
| `rank` | 320 | 17076.5 | 37477 | 53700 | 20881.6 | 15.5 |
| `feature`（v1） | 320 | 42474.5 | 57348 | 57810 | 35821.4 | 30.0 |

读法：

- `class` / `rank` 把 median 从 `word` 的 29.3k 压到 17.1k，但对**尾巴靠后**的目标更差（p90 53.7k > 51.8k）——数字块按 0→999 升序铺，尾巴 900+ 的目标要等整块。
- 本语料里 `class` 与 `rank` 完全同分：数字尾巴只有 0–999 与年份两档，`rank` 的「短数字→年份→四位数字」细分没有可分的对象。**这也说明评测语料的后缀分布会直接决定结论**，不能拿均匀分布当真理。
- `feature` v1 **更差**（median 42.5k）：逐候选加性打分给年份尾巴 +40 分，于是「所有词 × 所有年份」的 9600 条候选被整体抬到最前，把块序里「同一尾巴下先把 48 个词轮一遍」的交错打散了。带数字尾巴的目标因此整体后移。
- 多 seed 极差：`class` 15.5、`feature` 30、`word` 3148。前两者对词表行序几乎不敏感（尾巴优先），`word` 敏感——它的顺序就是词表顺序本身。

复现：`python3 scripts/pwaudit_order_eval.py --n 64 --seeds 5 --orders word,class,rank,feature --outdir /tmp/ev-wide`（本机 8 秒跑完）。

## 12. 候选级排序 v2：序列只算一次

v1 把「收齐全部候选 → 打分 → 排序」放在每次遍历里，于是每个目标都要重算一遍，并行时每个线程各持一份。v2 把它提到循环外：`Rules::feature_order()` 算一次，`main` 用 `Arc` 分给所有目标，`audit_target` 只在这条序列上 `take_while`。宽度闸门也收进 `order()`（唯一入口），上限 200 万 → 800 万。

`--budget-tries 0`（只铺序列、不试候选），wide 预设 184 词 × 374 万候选：

| 顺序 | 目标数 | jobs | 墙钟 | 峰值 RSS |
|---|---|---|---|---|
| `rank` | 1 | 1 | 7ms | 17MB |
| `rank` | 30 | 1 | 8ms | 17MB |
| `feature` | 1 | 1 | 1998ms | 416MB |
| `feature` | 30 | 1 | 1995ms | 416MB |
| `feature` | 30 | 1 / 2 / 8 | 2006 / 1960 / 2012ms | 416MB |

开销与目标数、线程数都无关：排序在开跑前做一次。v1 的对照是推算值：30 目标各排一次约 60s，8 线程时峰值约 3.3GB。

语义未变：`scripts/pwaudit_seeds.py --seeds 1 --n 30 --orders class,rank,feature --jobs 2` 的 tries 与 v1 逐位相同（`class` 19 270 520 / `rank` 8 616 000 / `feature` 35 901 210），「J7 命中结果比对」仍一致。

## 13. 公开口令频次表上的排序评测

前面各节的语料都是自己造的。这一节换公开数据：口令与频次取自 zxcvbn 的 `data/passwords.txt`（47 023 条，sha256 `6313cc5e…d951f`），词表取自 `google-10k-english` 的 `20k.txt`（小写去重、长度 ≥ 3，19 404 词，sha256 `4ed6e533…9ac0`）。前 5 000 条只训练块权重与词频，其余 42 023 条抽目标；目标只取落在 basic 预设候选空间内的（10 652 条），按 seed 抽 400 条。候选空间 19 404 × 107 = 2 076 228 条，预算 200 万。

| 顺序 | 命中 | median | p75 | p90 |
|---|---|---|---|---|
| `word` | 386 | 623 331 | 1 323 599 | 1 782 522 |
| `class` | 389 | 18 230 | 176 479 | 505 550 |
| `rank` | 389 | 18 230 | 176 479 | 505 550 |
| `score` | 396 | 18 301 | 59 012 | 426 896 |
| `feature` | 310 | 1 697 614 | 1 708 709 | 2 000 000 |

读法：

- `rank` 相对 `word` 34×；`class` 与 `rank` 又同分（basic 只有 0–99 两档后缀，`rank` 的细分没有对象）。
- `score` 中位与 `rank` 持平，p75 3.0×、p90 1.18×。差异全在数字后缀块内部：`rank` 的词序是词表序，`score` 是词频序，且数字块按「先轮后缀、再轮词」铺。按 `via` 拆：字典变体块 213 个目标中位 6 568（已经排在最前），`rule:digits` 170 个中位 178 326，`score` 把这批压到 59 215（3.0×）。
- 词频换成「只用数字块命中」或「只用变体块命中」统计，中位 18 231 / 18 301、p75 61 516 / 59 472——全局词频够用，不必加按块词频。
- `feature` 再负一次：中位是 `rank` 的 93×，400 个目标里 90 个预算内没跑到。
- 口径限制：目标按留出片等权抽，不按频次加权；训评不同段但同源（同一份 zxcvbn 频次表），不是跨语料泛化。

复现：`python3 scripts/pwaudit_public_eval.py --passwords passwords.txt --words 20k.txt --outdir out/public --n 400 --train-top 5000 --seed 1 --jobs 4`（两个输入自己下载，脚本不联网）。

## 14. 后阶层序：数字后缀按公开频次枚举

前面（§13）把瓶颈定位在数字后缀块：`rule:digits` 那批目标在 `score` 下中位 59 215，而字典块已经排在最前。这一节只动后缀的枚举顺序——0–9 与 10–99 两层按公开口令统计的频次降序排成常量表（`src/digit_order.rs`），3 位以上数字仍升序。候选多重集合不变（`tables_are_complete_permutations` 守住 0–9 与 10–99 都是完整排列），J7 集合比对仍成立。

表来自 zxcvbn `data/passwords.txt`（sha256 `6313cc5e…d951f`）训练片前 20 000 条，按口令频次加权统计「词干 + 1–2 位数字」：`1` 77 399 次、`2` 4 354、`7` 1 178；两位 `12` 3 617、`69` 1 634、`23` 1 128，`93`–`98` 一次没出现（非零后缀共 52 个）。

先建位置模型对账：`tries = 前序块大小之和 + 后缀层号 × 词数 + 词在词频序里的位置`。拿 390 个命中目标逐条对台账，**每条只差 1（0 基计数），最大偏差 1**——所以能先算再跑。

实测（n=200、basic、预算 200 万、seed 1、同一份语料，只换二进制）：

| 顺序 | 命中 | median | p75 | p90 |
|---|---|---|---|---|
| `score` 改前 | 197 | 15 852 | 56 509 | 310 513 |
| `score` 改后 | 197 | 15 852 | **38 880** | **271 838** |

主仓（同一份语料、n=400、另加 20 000 训练片那套目标）的对照更全，见 `bfxh/trit` 的 `docs/security/PWAUDIT-READINGS.md` §10.13：留出片 rows 5 000+ 上 p75 59 012 → 40 073、p90 426 896 → 272 710；rows 20 000+ 那套 median 42 249 → 23 291。

读法：

- 命中数不变（197），改的是顺序不是候选集合。p75 −31%、p90 −12%（n=200 样本比 n=400 粗，只当方向证）。
- 代价如实写：低频后缀（`93`–`98` 这类）被推到更后面。主流目标集中位由字典块决定，所以中位不动；收益体现在尾部。
- `rank` / `class` 仍走升序（`for_each_by_rank` 里那三块没动），读数逐位不变；只有 `score` / `feature` 走 `emit_block`。

复现：`python3 scripts/pwaudit_public_eval.py --passwords passwords.txt --words 20k.txt --outdir out/sec14 --n 200 --train-top 5000 --seed 1 --jobs 4 --orders score`。
