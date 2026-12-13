#!/usr/bin/env python3
"""合成语料生成器：已知口令 → 哈希清单（只用于本仓评测，不含真实数据）。

产出两份文件：
  --out    哈希清单（jsonl，一行一目标）
  --plain  明文对照表（jsonl， replay 用；不进台账）
"""
import argparse
import hashlib
import json
import random

WORDS = [
    "password", "admin", "hello", "test", "user", "welcome",
    "letmein", "qwerty", "master", "dragon", "monkey", "football",
]

ALGOS = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256}


def leet(w: str) -> str:
    table = str.maketrans({"a": "@", "e": "3", "i": "1", "o": "0", "s": "$"})
    return w.translate(table)


def make_password(rnd: random.Random) -> str:
    base = rnd.choice(WORDS)
    style = rnd.choice(["plain", "digit1", "digit2", "year", "leet", "cap"])
    if style == "plain":
        return base
    if style == "digit1":
        return base + str(rnd.randint(0, 9))
    if style == "digit2":
        return base + str(rnd.randint(0, 99))
    if style == "year":
        return base + str(rnd.randint(1900, 2099))
    if style == "leet":
        return leet(base)
    return base.capitalize()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=1000)
    ap.add_argument("--out", required=True, help="哈希清单 jsonl")
    ap.add_argument("--plain", required=True, help="明文对照 jsonl（仅评测）")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    rnd = random.Random(args.seed)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fo, open(
        args.plain, "w", encoding="utf-8", newline="\n"
    ) as fp:
        for i in range(args.n):
            pw = make_password(rnd)
            algo = rnd.choice(list(ALGOS))
            digest = ALGOS[algo](pw.encode("utf-8")).hexdigest()
            uid = f"u{i:04d}"
            fo.write(json.dumps({"id": uid, "algo": algo, "hash": digest}, ensure_ascii=False) + "\n")
            fp.write(json.dumps({"id": uid, "password": pw}, ensure_ascii=False) + "\n")

    print(f"生成 {args.n} 条：{args.out} / {args.plain}")


if __name__ == "__main__":
    main()
