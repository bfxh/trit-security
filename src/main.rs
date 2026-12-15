//! CLI：pwaudit —— 离线口令审计（三值判定、可复算台账）。
//!
//! 并行口径：`--jobs N` 按**目标**分片（一个目标只由一个线程处理），不是按候选分片。
//! 这样每个目标的 `tries` 与单线程完全一致，台账可逐字节复算；按候选分片会让
//! `tries` 随调度漂移，直接破坏 J2。

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::exit;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use pwaudit::metrics::Metrics;
use pwaudit::rules::{mask_space, Order, Preset, RuleSpec, Rules, ScoreModel};
use pwaudit::target::sha256;

mod kdf;
mod sched;

use crate::kdf::{Calib, Scheme};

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
    rules: Option<PathBuf>,
    preset: Preset,
    mask: Option<String>,
    mask_max_space: u64,
    order: Order,
    score: Option<PathBuf>,
    freq: Option<PathBuf>,
    budget_tries: u64,
    time_limit_ms: u64,
    budget_ms: u64,
    max_ram_mb: Option<u64>,
    max_cost_ms: u64,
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
            rules: None,
            preset: Preset::Basic,
            mask: None,
            mask_max_space: 1_000_000_000,
            order: Order::Word,
            score: None,
            freq: None,
            budget_tries: 1_000_000,
            time_limit_ms: 0,
            budget_ms: 0,
            max_ram_mb: None,
            max_cost_ms: 0,
            jobs: 1,
            auth: None,
            expect_sha: None,
        }
    }
}

struct Target {
    id: String,
    algo_raw: String,
    /// 解析好的方案：判定只走它，不再回头读 algo/hash 原始串。Err 就是台账里的 reason。
    scheme: Result<Scheme, &'static str>,
    /// 单候选估计耗时（毫秒），只用于 ETA 与闸门，不参与判定。
    est_ms: f64,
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
    let jobs = opt.jobs.clamp(1, 256);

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

    // 先按文件顺序解析全部目标；并行阶段只处理，不决定顺序。
    // 分两步：先把 (id, algo, scheme) 解出来，才有得标定；标定完再算每个目标的估计耗时。
    let raw: Vec<(String, String, Result<Scheme, &'static str>)> = {
        let reader = BufReader::new(targets_bytes.as_slice());
        let mut v = Vec::new();
        for line in reader.lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => continue,
            };
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            v.push(parse_target(t));
        }
        v
    };
    let calib = Calib::for_schemes(raw.iter().filter_map(|(_, _, s)| s.as_ref().ok()));
    let items: Vec<Target> = raw
        .into_iter()
        .map(|(id, algo_raw, scheme)| {
            let est_ms = scheme.as_ref().map(|s| calib.est_ms(s)).unwrap_or(0.0);
            Target {
                id,
                algo_raw,
                scheme,
                est_ms,
            }
        })
        .collect();
    // 慢哈希自己也要占内存（argon2 的 m 就是兆级），必须算进峰值，
    // 否则 m=1 GiB 的目标会在 --max-ram-mb 下静默通过、然后被 OOM 杀掉。
    let max_kdf_bytes = items
        .iter()
        .filter_map(|t| t.scheme.as_ref().ok())
        .map(|s| s.mem_bytes())
        .max()
        .unwrap_or(0);

    // 规则来源：外部文件优先，否则用预设。
    let (spec, rules_sha, preset_name, rules_bytes) = match &opt.rules {
        Some(p) => {
            let bytes = std::fs::read(p).unwrap_or_else(|e| {
                eprintln!("读不到规则文件 {}: {}", p.display(), e);
                exit(2);
            });
            let text = String::from_utf8(bytes.clone()).unwrap_or_else(|_| {
                eprintln!("规则文件不是 UTF-8：{}", p.display());
                exit(2);
            });
            let spec = RuleSpec::parse(&text).unwrap_or_else(|e| {
                eprintln!("规则文件非法（{}）：{}", p.display(), e);
                exit(2);
            });
            let sha = pwaudit::target::hex(&sha256(&bytes));
            (spec, Some(sha), "custom".to_string(), bytes.len() as u64)
        }
        None => (
            RuleSpec::preset(opt.preset),
            None,
            opt.preset.name().to_string(),
            0u64,
        ),
    };

    // 掩码必须带显式空间上界：算不出来或超界一律拒绝，不悄悄截断。
    if let Some(m) = &opt.mask {
        match mask_space(m) {
            None => {
                eprintln!("掩码非法：{}（只认 ?l / ?u / ?d / ?s 与字面量）", m);
                exit(2);
            }
            Some(space) => {
                if space > opt.mask_max_space {
                    eprintln!(
                        "掩码空间 {} 超过 --mask-max-space {}（想跑就显式提高上限）",
                        space, opt.mask_max_space
                    );
                    exit(2);
                }
            }
        }
    }

    // 内存预算：候选流式生成，峰值不随候选空间增长；这里管的是输入规模 + 线程缓冲 + 每线程 KDF 峰值。
    if let Some(cap_mb) = opt.max_ram_mb {
        let est = targets_bytes.len() as u64
            + dict_bytes.len() as u64
            + rules_bytes
            + (jobs as u64) * (1 << 20)
            + (jobs as u64) * max_kdf_bytes;
        if est > cap_mb.saturating_mul(1 << 20) {
            eprintln!(
                "内存预算不足：预估峰值 {:.1} MiB > --max-ram-mb {} MiB（清单 {:.1} MiB / 词表 {:.1} MiB / 每线程 1 MiB / KDF {:.1} MiB×{} 线程）",
                est as f64 / (1024.0 * 1024.0),
                cap_mb,
                targets_bytes.len() as f64 / (1024.0 * 1024.0),
                dict_bytes.len() as f64 / (1024.0 * 1024.0),
                max_kdf_bytes as f64 / (1024.0 * 1024.0),
                jobs
            );
            exit(3);
        }
    }

    // 单候选成本闸门：超过就别跑，明确记 unknown/cost_over_cap，而不是跑到一半超时。
    if opt.max_cost_ms > 0 {
        for t in items.iter().filter(|t| t.scheme.is_ok()) {
            if t.est_ms > opt.max_cost_ms as f64 {
                eprintln!(
                    "目标 {} 单候选估计 {:.1} ms 超过 --max-cost-ms {}（{}）",
                    t.id, t.est_ms, opt.max_cost_ms, t.algo_raw
                );
            }
        }
    }

    let (quotas, fast_try_ns) = if opt.budget_ms > 0 {
        sched::plan(
            &items,
            &calib,
            opt.budget_ms,
            opt.budget_tries,
            opt.max_cost_ms,
        )
    } else {
        (vec![opt.budget_tries; items.len()], 0.0)
    };
    let quotas = Arc::new(quotas);

    let targets_sha = pwaudit::target::hex(&sha256(&targets_bytes));
    let dict_sha = pwaudit::target::hex(&sha256(&dict_bytes));

    if let Some(exp) = &opt.expect_sha {
        if exp.trim().to_ascii_lowercase() != targets_sha {
            eprintln!("清单 sha256 与 --expect-sha256 不符（J6）");
            exit(3);
        }
    }

    let rules = Arc::new(
        Rules::load(&dict_path, spec, opt.mask.clone(), opt.order).unwrap_or_else(|e| {
            eprintln!("词表解析失败: {}", e);
            exit(2);
        }),
    );

    // 打分排序的模型：权重 + 词频，只影响顺序、不增删候选。
    // 候选级排序的全量序列只算一次（与目标无关）：上限按「一份完整序列」定，超了直接拒，
    // 不静默退回别的顺序（退回会让台账里的 order 与真实顺序不符）。
    if opt.order == Order::Feature && rules.estimate() > FEATURE_ORDER_MAX {
        eprintln!(
            "--order feature 的候选上界是 {}，当前 {}；把 --mask 去掉或调小 digit_max / years 再来",
            FEATURE_ORDER_MAX,
            rules.estimate()
        );
        std::process::exit(2);
    }
    let feature_order = if opt.order == Order::Feature {
        Some(Arc::new(rules.feature_order()))
    } else {
        None
    };

    let (score_model, score_sha, freq_sha) = if opt.order == Order::Score {
        let sp = match &opt.score {
            Some(p) => p.clone(),
            None => {
                eprintln!("--order score 需要 --score <权重文件>");
                exit(2);
            }
        };
        let bytes = std::fs::read(&sp).unwrap_or_else(|e| {
            eprintln!("读不到权重文件 {}: {}", sp.display(), e);
            exit(2);
        });
        let text = String::from_utf8(bytes.clone()).unwrap_or_else(|_| {
            eprintln!("权重文件不是 UTF-8：{}", sp.display());
            exit(2);
        });
        let weights = ScoreModel::parse_weights(&text).unwrap_or_else(|e| {
            eprintln!("权重文件非法（{}）：{}", sp.display(), e);
            exit(2);
        });
        let (freq, freq_sha) = match &opt.freq {
            Some(p) => {
                let b = std::fs::read(p).unwrap_or_else(|e| {
                    eprintln!("读不到词频文件 {}: {}", p.display(), e);
                    exit(2);
                });
                let t = String::from_utf8(b.clone()).unwrap_or_else(|_| {
                    eprintln!("词频文件不是 UTF-8：{}", p.display());
                    exit(2);
                });
                (
                    ScoreModel::parse_freq(&t),
                    Some(pwaudit::target::hex(&sha256(&b))),
                )
            }
            None => (Default::default(), None),
        };
        (
            Some(ScoreModel { weights, freq }),
            Some(pwaudit::target::hex(&sha256(&bytes))),
            freq_sha,
        )
    } else {
        (None, None, None)
    };
    let score_model = Arc::new(score_model);

    let mut out = File::create(&out_path).unwrap_or_else(|e| {
        eprintln!("写不了台账 {}: {}", out_path.display(), e);
        exit(2);
    });

    let mask_json = match &opt.mask {
        Some(m) => format!("\"{}\"", json_escape(m)),
        None => "null".to_string(),
    };
    let rules_sha_json = match &rules_sha {
        Some(v) => format!("\"{}\"", v),
        None => "null".to_string(),
    };
    let score_sha_json = match &score_sha {
        Some(v) => format!("\"{}\"", v),
        None => "null".to_string(),
    };
    let freq_sha_json = match &freq_sha {
        Some(v) => format!("\"{}\"", v),
        None => "null".to_string(),
    };
    let ram_json = match opt.max_ram_mb {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    };
    writeln!(
        out,
        "{{\"schema\":\"pwaudit/1\",\"kind\":\"meta\",\"targets_sha256\":\"{}\",\"dict_sha256\":\"{}\",\"rules_sha256\":{},\"auth\":\"{}\",\"preset\":\"{}\",\"order\":\"{}\",\"mask\":{},\"mask_max_space\":{},\"budget_tries\":{},\"budget_time_ms\":{},\"budget_ms\":{},\"fast_try_ns\":{:.6},\"max_ram_mb\":{},\"max_cost_ms\":{},\"kdf_calib\":{},\"jobs\":{},\"score_sha256\":{},\"freq_sha256\":{}}}",
        targets_sha,
        dict_sha,
        rules_sha_json,
        json_escape(&auth),
        preset_name,
        opt.order.name(),
        mask_json,
        opt.mask_max_space,
        opt.budget_tries,
        opt.time_limit_ms,
        opt.budget_ms,
        fast_try_ns,
        ram_json,
        opt.max_cost_ms,
        calib.as_json(),
        jobs,
        score_sha_json,
        freq_sha_json
    )
    .ok();

    let items = Arc::new(items);

    let deadline = if opt.time_limit_ms > 0 {
        Some(Instant::now() + std::time::Duration::from_millis(opt.time_limit_ms))
    } else {
        None
    };
    let next = Arc::new(AtomicUsize::new(0));
    let collected: Arc<Mutex<Vec<(usize, Outcome, u64)>>> =
        Arc::new(Mutex::new(Vec::with_capacity(items.len())));

    let budget_label: &'static str = if opt.budget_ms > 0 { "ms" } else { "tries" };
    let started = Instant::now();
    let mut handles = Vec::with_capacity(jobs);
    for _ in 0..jobs {
        let items = Arc::clone(&items);
        let rules = Arc::clone(&rules);
        let next = Arc::clone(&next);
        let collected = Arc::clone(&collected);
        let score_model = Arc::clone(&score_model);
        let feature_order = feature_order.clone();
        let quotas = Arc::clone(&quotas);
        let cost_cap_ms = opt.max_cost_ms;
        handles.push(thread::spawn(move || loop {
            let i = next.fetch_add(1, Ordering::SeqCst);
            if i >= items.len() {
                break;
            }
            let started_one = Instant::now();
            let model_ref = score_model.as_ref().as_ref();
            let outcome = audit_target(
                &items[i],
                &rules,
                model_ref,
                feature_order.as_ref().map(|v| v.as_slice()),
                (quotas[i], budget_label),
                deadline,
                cost_cap_ms,
            );
            let elapsed_ms = started_one.elapsed().as_millis() as u64;
            collected.lock().unwrap().push((i, outcome, elapsed_ms));
        }));
    }
    for h in handles {
        h.join().ok();
    }
    let mut rows = {
        let mut g = collected.lock().unwrap();
        std::mem::take(&mut *g)
    };
    rows.sort_by_key(|(i, _, _)| *i);

    let mut counts = [0u64; 3];
    let mut total_tries = 0u64;
    let mut elapsed_ms_values: Vec<u64> = Vec::with_capacity(rows.len());
    let mut all = Metrics::default();

    for (i, outcome, elapsed_ms) in &rows {
        let parsed = &items[*i];
        elapsed_ms_values.push(*elapsed_ms);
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
            "{{\"schema\":\"pwaudit/1\",\"id\":\"{}\",\"algo\":\"{}\",\"kdf\":{},\"family\":\"{}\",\"verdict\":\"{}\",\"found_sha256\":{},\"length\":{},\"via\":{},\"tries\":{},\"elapsed_ms\":{},\"est_ms\":{},\"budget_hit\":{},\"reason\":{}}}",
            json_escape(&parsed.id),
            json_escape(&parsed.algo_raw),
            parsed
                .scheme
                .as_ref()
                .map(|s| s.params_json())
                .unwrap_or_else(|_| "null".to_string()),
            parsed.scheme.as_ref().map(|s| s.name()).unwrap_or("-"),
            outcome.verdict.as_str(),
            found_json,
            len_json,
            via_json,
            outcome.tries,
            elapsed_ms,
            parsed.est_ms,
            match outcome.budget_hit {
                Some(b) => format!("\"{}\"", b),
                None => "null".to_string(),
            },
            reason_json
        )
        .ok();

        println!(
            "{}  {}  tries={}  elapsed={}ms",
            if outcome.verdict == Verdict::Cracked {
                "HIT "
            } else {
                "MISS"
            },
            parsed.id,
            outcome.tries,
            elapsed_ms
        );
    }

    let total_ms = started.elapsed().as_millis() as u64;
    let wall_s = total_ms as f64 / 1000.0;
    let tps = if wall_s > 0.0 {
        total_tries as f64 / wall_s
    } else {
        0.0
    };

    println!();
    println!(
        "汇总：cracked={}  not_within_budget={}  unknown={}",
        counts[0], counts[1], counts[2]
    );
    println!(
        "尝试总数 {}，总耗时 {}ms，吞吐 {:.0} tries/s（{} 线程）",
        total_tries, total_ms, tps, jobs
    );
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

/// 把清单一行解成 (id, algo 原文, 方案)。`hash` 列必须是 PHC 串或十六进制摘要。
fn parse_target(line: &str) -> (String, String, Result<Scheme, &'static str>) {
    let (id, algo, hash) = if line.starts_with('{') {
        let id = json_field(line, "id").unwrap_or_default();
        let algo = match json_field(line, "algo") {
            Some(a) => a,
            None => return (id, "(bad-input)".to_string(), Err("missing_algo")),
        };
        let hash = match json_field(line, "hash") {
            Some(h) => h,
            None => return (id, algo, Err("missing_hash")),
        };
        (id, algo, hash)
    } else {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 3 {
            return (
                parts.first().copied().unwrap_or("(bad-input)").to_string(),
                "(bad-input)".to_string(),
                Err("tsv_needs_id_algo_hash"),
            );
        }
        (
            parts[0].to_string(),
            parts[1].to_string(),
            parts[2].to_string(),
        )
    };
    let scheme = Scheme::parse(&algo, &hash);
    (id, algo, scheme)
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

/// `--order feature` 的候选上限：序列整轮只算一次，800 万条约 500 MB，再大就不是「排序」该做的事了。
const FEATURE_ORDER_MAX: u64 = 8_000_000;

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
    model: Option<&ScoreModel>,
    feature: Option<&[(String, &'static str)]>,
    budget: (u64, &'static str),
    deadline: Option<Instant>,
    cost_cap_ms: u64,
) -> Outcome {
    let (budget_tries, budget_label) = budget;
    let scheme = match &target.scheme {
        Ok(s) => s,
        Err(reason) => {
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
    // 闸门在跑之前判：慢哈希单候选就可能几秒，跑到一半再停没有意义。
    if cost_cap_ms > 0 && target.est_ms > cost_cap_ms as f64 {
        return Outcome {
            verdict: Verdict::Unknown,
            found: None,
            via: None,
            tries: 0,
            budget_hit: None,
            reason: Some("cost_over_cap"),
        };
    }
    // 慢哈希的一次判定本身就是毫秒级，按 4096 次才看表会把 --time-limit-ms 拖得很长。
    let deadline_stride: u64 = if scheme.is_slow() { 1 } else { 4096 };

    let mut n: u64 = 0;
    let mut found: Option<String> = None;
    let mut via: Option<&'static str> = None;
    let mut budget_hit: Option<&'static str> = None;

    let mut visit = |cand: &str, r: &'static str| -> bool {
        if let Some(dl) = deadline {
            if n.is_multiple_of(deadline_stride) && Instant::now() >= dl {
                budget_hit = Some("time");
                return false;
            }
        }
        if n >= budget_tries {
            budget_hit = Some(budget_label);
            return false;
        }
        n += 1;
        if scheme.matches(cand) {
            found = Some(cand.to_string());
            via = Some(r);
            return false;
        }
        true
    };
    match (model, feature) {
        (Some(m), _) => {
            rules.for_each_scored(&mut visit, m);
        }
        // 预计算的候选级顺序：整轮只算一次，所有目标共用同一条序列
        (None, Some(seq)) => {
            for (cand, kind) in seq {
                if !visit(cand, kind) {
                    break;
                }
            }
        }
        (None, None) => {
            rules.for_each(&mut visit);
        }
    }

    if let Some(p) = found {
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
    }
}

fn parse_args() -> Opt {
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        eprintln!(
            "用法：pwaudit --targets <jsonl|tsv> --dict <词表> --out <台账> --i-own-this \"<授权声明>\"\n\
             \x20      [--preset dict|basic|full|wide] [--rules <规则文件>] [--order word|class|rank|score|feature] [--score <权重>] [--freq <词频>]\n\
             \x20      [--mask '?l?l?d?d'] [--mask-max-space N]\n\
             \x20      [--budget-tries N] [--time-limit-ms N] [--budget-ms N] [--max-ram-mb N] [--max-cost-ms N] [--jobs N] [--expect-sha256 <hex>]"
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
            "--rules" => opt.rules = Some(PathBuf::from(val())),
            "--i-own-this" => opt.auth = Some(val()),
            "--expect-sha256" => opt.expect_sha = Some(val()),
            "--mask" => opt.mask = Some(val()),
            "--mask-max-space" => {
                let v = val();
                opt.mask_max_space = v.parse().unwrap_or_else(|_| {
                    eprintln!("--mask-max-space 需要非负整数");
                    exit(2);
                })
            }
            "--order" => {
                let v = val();
                opt.order = Order::parse(&v).unwrap_or_else(|| {
                    eprintln!("--order 只接受 word / class / rank / score / feature");
                    exit(2);
                })
            }
            "--score" => opt.score = Some(PathBuf::from(val())),
            "--freq" => opt.freq = Some(PathBuf::from(val())),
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
            "--budget-ms" => {
                let v = val();
                opt.budget_ms = v.parse().unwrap_or_else(|_| {
                    eprintln!("--budget-ms 需要非负整数（0 表示不启用毫秒调度）");
                    exit(2);
                })
            }
            "--max-cost-ms" => {
                opt.max_cost_ms = val().parse().unwrap_or_else(|_| {
                    eprintln!("--max-cost-ms 需要一个非负整数");
                    exit(2)
                })
            }
            "--max-ram-mb" => {
                let v = val();
                let n: u64 = v.parse().unwrap_or_else(|_| {
                    eprintln!("--max-ram-mb 需要非负整数");
                    exit(2);
                });
                opt.max_ram_mb = if n == 0 { None } else { Some(n) };
            }
            "--jobs" => {
                let v = val();
                opt.jobs = v.parse().unwrap_or_else(|_| {
                    eprintln!("--jobs 需要正整数");
                    exit(2);
                });
                if opt.jobs == 0 {
                    eprintln!("--jobs 需要正整数");
                    exit(2);
                }
            }
            "--preset" => {
                let v = val();
                opt.preset = Preset::parse(&v).unwrap_or_else(|| {
                    eprintln!("--preset 只接受 dict / basic / full / wide");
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
