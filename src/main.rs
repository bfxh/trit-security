//! CLI：pwaudit —— 离线口令审计（三值判定、可复算台账）。

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::exit;
use std::time::Instant;

use pwaudit::metrics::Metrics;
use pwaudit::rules::{Preset, Rules};
use pwaudit::target::{sha256, Algo};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Verdict {
    Cracked,
    NotWithinBudget,
    Unknown,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Cracked => "cracked",
            Verdict::NotWithinBudget => "not_within_budget",
            Verdict::Unknown => "unknown",
        }
    }
}

struct Opt {
    targets: Option<PathBuf>,
    out: Option<PathBuf>,
    dict: Option<PathBuf>,
    preset: Preset,
    mask: Option<String>,
    budget_tries: u64,
    time_limit_ms: u64,
    jobs: usize,
    auth: Option<String>,
    expect_sha: Option<String>,
}

impl Default for Opt {
    fn default() -> Self {
        Opt {
            targets: None,
            out: None,
            dict: None,
            preset: Preset::Basic,
            mask: None,
            budget_tries: 1_000_000,
            time_limit_ms: 0,
            jobs: 1,
            auth: None,
            expect_sha: None,
        }
    }
}

struct Target {
    id: String,
    algo_raw: String,
    hash: String,
}

struct Outcome {
    verdict: Verdict,
    found: Option<String>,
    via: Option<&'static str>,
    tries: u64,
    budget_hit: Option<&'static str>,
    reason: Option<&'static str>,
}

fn main() {
    let opt = parse_args();

    let targets_path = match &opt.targets {
        Some(p) => p.clone(),
        None => {
            eprintln!("缺少 --targets <路径>");
            exit(2);
        }
    };
    let out_path = match &opt.out {
        Some(p) => p.clone(),
        None => {
            eprintln!("缺少 --out <路径>");
            exit(2);
        }
    };
    let dict_path = match &opt.dict {
        Some(p) => p.clone(),
        None => {
            eprintln!("缺少 --dict <词表路径>");
            exit(2);
        }
    };
    let auth = match &opt.auth {
        Some(a) => a.clone(),
        None => {
            eprintln!("缺少 --i-own-this \"<授权声明>\"：本模块只处理使用者自己的清单");
            exit(2);
        }
    };
    if opt.jobs != 1 {
        eprintln!("注意：M0 单线程，--jobs {} 按 1 执行", opt.jobs);
    }

    let targets_bytes = std::fs::read(&targets_path).unwrap_or_else(|e| {
        eprintln!("读不到清单 {}: {}", targets_path.display(), e);
        exit(2);
    });
    let dict_bytes = std::fs::read(&dict_path).unwrap_or_else(|e| {
        eprintln!("读不到词表 {}: {}", dict_path.display(), e);
        exit(2);
    });
    // J6：清单里出现 URL 形态直接拒绝——本模块没有网络栈。
    if targets_bytes.windows(3).any(|w| w == b"://") {
        eprintln!("清单里出现 URL 形态，拒绝执行（J6：不做在线）");
        exit(3);
    }

    let targets_sha = pwaudit::target::hex(&sha256(&targets_bytes));
    let dict_sha = pwaudit::target::hex(&sha256(&dict_bytes));

    if let Some(exp) = &opt.expect_sha {
        if exp.trim().to_ascii_lowercase() != targets_sha {
            eprintln!("清单 sha256 与 --expect-sha256 不符（J6）");
            exit(3);
        }
    }

    let rules = Rules::load(&dict_path, opt.preset, opt.mask.clone()).unwrap_or_else(|e| {
        eprintln!("词表解析失败: {}", e);
        exit(2);
    });

    let mut out = File::create(&out_path).unwrap_or_else(|e| {
        eprintln!("写不了台账 {}: {}", out_path.display(), e);
        exit(2);
    });

    let mask_json = match &opt.mask {
        Some(m) => format!("\"{}\"", json_escape(m)),
        None => "null".to_string(),
    };
    writeln!(
        out,
        "{{\"schema\":\"pwaudit/1\",\"kind\":\"meta\",\"targets_sha256\":\"{}\",\"dict_sha256\":\"{}\",\"auth\":\"{}\",\"preset\":\"{}\",\"mask\":{},\"budget_tries\":{},\"budget_time_ms\":{},\"jobs\":1}}",
        targets_sha,
        dict_sha,
        json_escape(&auth),
        opt.preset.name(),
        mask_json,
        opt.budget_tries,
        opt.time_limit_ms
    )
    .ok();

    let deadline = if opt.time_limit_ms > 0 {
        Some(Instant::now() + std::time::Duration::from_millis(opt.time_limit_ms))
    } else {
        None
    };

    let reader = BufReader::new(targets_bytes.as_slice());
    let mut counts = [0u64; 3];
    let mut total_tries = 0u64;
    let mut elapsed_ms_values: Vec<u64> = Vec::new();
    let mut all = Metrics::default();
    let started = Instant::now();

    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => continue,
        };
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }

        let parsed = parse_target(t);
        let started_one = Instant::now();
        let outcome = match parsed {
            Err(reason) => Outcome {
                verdict: Verdict::Unknown,
                found: None,
                via: None,
                tries: 0,
                budget_hit: None,
                reason: Some(reason),
            },
            Ok(ref target) => audit_target(target, &rules, &auth, opt.budget_tries, deadline),
        };
        let elapsed_ms = started_one.elapsed().as_millis() as u64;
        elapsed_ms_values.push(elapsed_ms);

        counts[match outcome.verdict {
            Verdict::Cracked => 0,
            Verdict::NotWithinBudget => 1,
            Verdict::Unknown => 2,
        }] += 1;
        total_tries += outcome.tries;
        all.tries += outcome.tries;
        if let Some(v) = outcome.via {
            all.hits += 1;
            *all.by_rule.entry(v).or_insert(0) += 1;
        }

        let found_json = match &outcome.found {
            Some(p) => format!("\"{}\"", pwaudit::target::hex(&sha256(p.as_bytes()))),
            None => "null".to_string(),
        };
        let len_json = match &outcome.found {
            Some(p) => p.chars().count().to_string(),
            None => "null".to_string(),
        };
        let via_json = match outcome.via {
            Some(v) => format!("\"{}\"", v),
            None => "null".to_string(),
        };
        let reason_json = match outcome.reason {
            Some(r) => format!("\"{}\"", r),
            None => "null".to_string(),
        };

        writeln!(
            out,
            "{{\"schema\":\"pwaudit/1\",\"id\":\"{}\",\"algo\":\"{}\",\"verdict\":\"{}\",\"found_sha256\":{},\"length\":{},\"via\":{},\"tries\":{},\"elapsed_ms\":{},\"budget_hit\":{},\"reason\":{}}}",
            json_escape(
                parsed
                    .as_ref()
                    .map(|t| t.id.as_str())
                    .unwrap_or("(bad-input)")
            ),
            json_escape(
                parsed
                    .as_ref()
                    .map(|t| t.algo_raw.as_str())
                    .unwrap_or("(bad-input)")
            ),
            outcome.verdict.as_str(),
            found_json,
            len_json,
            via_json,
            outcome.tries,
            elapsed_ms,
            match outcome.budget_hit {
                Some(b) => format!("\"{}\"", b),
                None => "null".to_string(),
            },
            reason_json
        )
        .ok();

        println!(
            "{}  {}  tries={}  elapsed={}ms",
            if outcome.verdict == Verdict::Cracked { "HIT " } else { "MISS" },
            parsed.as_ref().map(|t| t.id.as_str()).unwrap_or("(bad-input)"),
            outcome.tries,
            elapsed_ms
        );
    }

    let total_ms = started.elapsed().as_millis() as u64;
    let tps = if total_ms > 0 {
        total_tries as f64 / (total_ms as f64 / 1000.0)
    } else {
        0.0
    };

    println!();
    println!("汇总：cracked={}  not_within_budget={}  unknown={}", counts[0], counts[1], counts[2]);
    println!("尝试总数 {}，总耗时 {}ms，吞吐 {:.0} tries/s（单线程）", total_tries, total_ms, tps);
    println!(
        "单目标耗时 p50={}ms  p90={}ms",
        pwaudit::metrics::percentile(&elapsed_ms_values, 0.5),
        pwaudit::metrics::percentile(&elapsed_ms_values, 0.9)
    );
    if !all.by_rule.is_empty() {
        let top = all.top_rules(6);
        let mut s = String::new();
        for (k, v) in top {
            s.push_str(&format!("{}={} ", k, v));
        }
        println!("命中规则归因：{}", s.trim_end());
    }
    println!("台账：{}", out_path.display());
}

fn parse_target(line: &str) -> Result<Target, &'static str> {
    if line.starts_with('{') {
        let id = json_field(line, "id").unwrap_or_default();
        let algo = json_field(line, "algo").ok_or("missing_algo")?;
        let hash = json_field(line, "hash").ok_or("missing_hash")?;
        Ok(Target { id, algo_raw: algo, hash })
    } else {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 {
            return Err("tsv_needs_id_algo_hash");
        }
        Ok(Target {
            id: parts[0].to_string(),
            algo_raw: parts[1].to_string(),
            hash: parts[2].to_string(),
        })
    }
}

fn json_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let pos = line.find(&pat)? + pat.len();
    let rest = &line[pos..];
    let colon = rest.find(':')? + 1;
    let rest = &rest[colon..];
    let mut chars = rest.chars().skip_while(|c| c.is_whitespace());
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let e = chars.next()?;
                out.push(match e {
                    'n' => '\n',
                    't' => '\t',
                    '"' => '"',
                    '\\' => '\\',
                    other => other,
                });
            }
            _ => out.push(c),
        }
    }
    None
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn audit_target(
    target: &Target,
    rules: &Rules,
    _auth: &str,
    budget_tries: u64,
    deadline: Option<Instant>,
) -> Outcome {
    let algo = match Algo::parse(&target.algo_raw) {
        Some(a) => a,
        None => {
            let reason = if is_slow_kdf(&target.algo_raw) {
                "unsupported_kdf"
            } else {
                "unknown_algo"
            };
            return Outcome {
                verdict: Verdict::Unknown,
                found: None,
                via: None,
                tries: 0,
                budget_hit: None,
                reason: Some(reason),
            };
        }
    };

    let h = target.hash.trim().to_ascii_lowercase();
    if h.len() != algo.hex_len() || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return Outcome {
            verdict: Verdict::Unknown,
            found: None,
            via: None,
            tries: 0,
            budget_hit: None,
            reason: Some("bad_input"),
        };
    }

    let mut n: u64 = 0;
    let mut found: Option<String> = None;
    let mut via: Option<&'static str> = None;
    let mut budget_hit: Option<&'static str> = None;

    rules.for_each(|cand, r| {
        if let Some(dl) = deadline {
            if n % 4096 == 0 && Instant::now() >= dl {
                budget_hit = Some("time");
                return false;
            }
        }
        if n >= budget_tries {
            budget_hit = Some("tries");
            return false;
        }
        n += 1;
        if algo.digest(cand) == h {
            found = Some(cand.to_string());
            via = Some(r);
            return false;
        }
        true
    });

    let outcome = if let Some(p) = found {
        Outcome {
            verdict: Verdict::Cracked,
            found: Some(p),
            via,
            tries: n,
            budget_hit: None,
            reason: None,
        }
    } else {
        Outcome {
            verdict: Verdict::NotWithinBudget,
            found: None,
            via: None,
            tries: n,
            budget_hit: Some(budget_hit.unwrap_or("space")),
            reason: None,
        }
    };
    outcome
}

fn is_slow_kdf(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("bcrypt") || l.contains("scrypt") || l.contains("argon") || l.contains("pbkdf")
}

fn parse_args() -> Opt {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        eprintln!(
            "用法：pwaudit --targets <jsonl|tsv> --dict <词表> --out <台账> --i-own-this \"<授权声明>\"\n\
             \x20      [--preset dict|basic|full] [--mask '?l?l?d?d'] [--budget-tries N] [--time-limit-ms N] [--expect-sha256 <hex>]"
        );
        exit(2);
    }
    let mut opt = Opt::default();
    let mut i = 1;
    while i < args.len() {
        let key = args[i].as_str();
        let mut val = || -> String {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| {
                eprintln!("{} 缺少取值", key);
                exit(2);
            })
        };
        match key {
            "--targets" => opt.targets = Some(PathBuf::from(val())),
            "--out" => opt.out = Some(PathBuf::from(val())),
            "--dict" => opt.dict = Some(PathBuf::from(val())),
            "--i-own-this" => opt.auth = Some(val()),
            "--expect-sha256" => opt.expect_sha = Some(val()),
            "--mask" => opt.mask = Some(val()),
            "--budget-tries" => {
                let v = val();
                opt.budget_tries = v.parse().unwrap_or_else(|_| {
                    eprintln!("--budget-tries 需要非负整数");
                    exit(2);
                })
            }
            "--time-limit-ms" => {
                let v = val();
                opt.time_limit_ms = v.parse().unwrap_or_else(|_| {
                    eprintln!("--time-limit-ms 需要非负整数");
                    exit(2);
                })
            }
            "--jobs" => {
                let v = val();
                opt.jobs = v.parse().unwrap_or(1);
            }
            "--preset" => {
                let v = val();
                opt.preset = Preset::parse(&v).unwrap_or_else(|| {
                    eprintln!("--preset 只接受 basic / full");
                    exit(2);
                })
            }
            other => {
                eprintln!("未知参数：{}", other);
                exit(2);
            }
        }
        i += 1;
    }
    opt
}
