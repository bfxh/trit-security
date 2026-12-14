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

## 2. 标定：每族一个数，写进台账 meta

启动时对每族跑两次最小实例取较快值，得到「每成本单位的纳秒数」（bcrypt `2^cost`、scrypt `N·r·p`、argon2 `m·t`）。本轮机器：

| 族 | `kdf_calib`（ns/单位） |
|---|---|
| bcrypt | 64,618 |
| scrypt | 268.5 |
| argon2 | 2,343.6 |

标定值机器相关，换机器就变；只用于 ETA 与闸门，不参与判定。

## 3. 单次猜测耗时：估计 vs 实测

清单 6 条（bcrypt cost 5/10、scrypt ln=10/14、argon2id 4 MiB/t=2、argon2id 64 MiB/t=3），词表 64 词、口令在最后，跑 3 次取中位：

| 目标 | 参数 | 实测 ms/次 | `est_ms` | 估计/实测 |
|---|---|---|---|---|
| bcrypt5 | cost=5 | 1.98 | 2.05 | 1.04× |
| bcrypt10 | cost=10 | 62.9 | 65.5 | 1.04× |
| scrypt_ln10 | N=1024,r=8,p=1 | 1.81 | 2.21 | 1.22× |
| scrypt_ln14 | N=16384,r=8,p=1 | 30.3 | 35.4 | 1.17× |
| argon2id_4m | m=4096,t=2,p=1 | 4.11 | 19.3 | 4.70× |
| argon2id_64m | m=65536,t=3,p=1 | 135.6 | 463 | 3.41× |

读法：bcrypt 与 scrypt 的估计在 ±25% 内；**argon2 系统性偏高 3–5×**——标定用最小实例（`m` 很小），每次调用的固定开销占了大头，真实参数的 `m` 把这块摊薄。方向是安全的（不会把 ETA 说小），代价是大 argon2 目标会被闸门提前拒。这是已知偏差，不改口径，写进未证栏。

## 4. 成本伸缩是否跟参数同向

- bcrypt cost 5 → 10：实测 31.8×（`2^5=32`）。
- scrypt ln 10 → 14：实测 16.7×（`2^4=16`）。
- argon2 4 MiB,t=2 → 64 MiB,t=3：成本单位 24×，实测 33× ——单位变贵，大 `m` 的缓存/带宽代价上来了。**这正是不做跨族强度结论的原因**。

## 5. 成本闸门 `--max-cost-ms`

同一份 6 条清单，只改闸门：

| `--max-cost-ms` | cracked | unknown | 说明 |
|---|---|---|---|
| 0（不设） | 6 | 0 | 384 次尝试、约 17 s |
| 5 | 2 | 4 | 通过：bcrypt5（2.05 ms）、scrypt_ln10（2.2 ms）；拒绝：bcrypt10 / scrypt_ln14 / 两条 argon2 |
| 1 | 0 | 6 | 全拒，`tries=0`、`reason=cost_over_cap`，进程正常退出 |

`cap=5` 把 argon2id_4m（估计 19.3 ms、实测 4.1 ms）也拒了，属**保守误拒**，不是漏放；闸门错的方向必须只往「多拒」这一侧。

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

- 标定是单进程、单次、本机 release；容器限频、热降频、异构核都会让 `est_ms` 漂。
- 只认 PHC 形式的 bcrypt / scrypt / argon2(v=19)；crypt 的 `$7$`、argon2 v=16、PBKDF2 族遇到即 `Unknown`。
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