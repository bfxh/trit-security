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
- 认的串：PHC 形式的 bcrypt / scrypt / argon2(v=19) + crypt(3) 的 `$7$`；argon2 v=16、PBKDF2 族遇到即 `Unknown`。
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
