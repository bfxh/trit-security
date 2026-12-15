//! 候选生成：字典 / 变异 / 掩码。全部确定、可枚举、可算总数。
//!
//! 规则来源两处：预设（`--preset dict|basic|full`）与外部规则文件（`--rules <path>`，
//! 行式 `key = value` 格式，见 `RuleSpec::parse` 的文档注释）。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Dict,
    Lower,
    Upper,
    Cap,
    Rev,
    Dup,
    Leet,
    /// 词 + 单个符号（`!@#$%^&*.-_`）
    Symbol,
    /// 词 + 符号 + 一位数字
    SepDigit,
    /// 词 + 四位补零数字（`0000`..`9999`）
    Pad4,
}

impl Variant {
    pub fn name(self) -> &'static str {
        match self {
            Variant::Dict => "dict",
            Variant::Lower => "dict:lower",
            Variant::Upper => "dict:upper",
            Variant::Cap => "dict:cap",
            Variant::Rev => "dict:rev",
            Variant::Dup => "dict:dup",
            Variant::Leet => "rule:leet",
            Variant::Symbol => "rule:symbol",
            Variant::SepDigit => "rule:sep",
            Variant::Pad4 => "rule:pad4",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dict" => Some(Variant::Dict),
            "lower" => Some(Variant::Lower),
            "upper" => Some(Variant::Upper),
            "cap" => Some(Variant::Cap),
            "rev" => Some(Variant::Rev),
            "dup" => Some(Variant::Dup),
            "leet" => Some(Variant::Leet),
            "symbol" => Some(Variant::Symbol),
            "sep" => Some(Variant::SepDigit),
            "pad4" => Some(Variant::Pad4),
            _ => None,
        }
    }

    /// 一词只产出一个候选，还是展开成一族候选。
    pub fn is_expansion(self) -> bool {
        matches!(self, Variant::Symbol | Variant::SepDigit | Variant::Pad4)
    }

    /// 展开型变体的候选数（单串型为 1）。
    pub fn width(self) -> u64 {
        match self {
            Variant::Symbol => SYMBOLS.chars().count() as u64,
            Variant::SepDigit => SYMBOLS.chars().count() as u64 * 10,
            Variant::Pad4 => 10_000,
            _ => 1,
        }
    }

    fn render(self, w: &str) -> String {
        match self {
            Variant::Dict => w.to_string(),
            Variant::Lower => w.to_lowercase(),
            Variant::Upper => w.to_uppercase(),
            Variant::Cap => {
                let mut chars = w.chars();
                match chars.next() {
                    Some(c) => {
                        let mut s = c.to_uppercase().to_string();
                        s.push_str(&chars.as_str().to_lowercase());
                        s
                    }
                    None => String::new(),
                }
            }
            Variant::Rev => w.chars().rev().collect(),
            Variant::Dup => format!("{}{}", w, w),
            Variant::Leet => leetify(w),
            Variant::Symbol | Variant::SepDigit | Variant::Pad4 => w.to_string(),
        }
    }
}

const SYMBOLS: &str = "!@#$%^&*.-_";

const ALL_VARIANTS: [Variant; 7] = [
    Variant::Dict,
    Variant::Lower,
    Variant::Upper,
    Variant::Cap,
    Variant::Rev,
    Variant::Dup,
    Variant::Leet,
];

const WIDE_VARIANTS: [Variant; 10] = [
    Variant::Dict,
    Variant::Lower,
    Variant::Upper,
    Variant::Cap,
    Variant::Rev,
    Variant::Dup,
    Variant::Leet,
    Variant::Symbol,
    Variant::SepDigit,
    Variant::Pad4,
];

/// 一条规则的全部参数：开哪些变体、后缀数字上界、年份区间（闭区间）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub variants: Vec<Variant>,
    pub digit_max: u32,
    pub years: Option<(u32, u32)>,
    pub dates: bool,
}

impl Default for RuleSpec {
    fn default() -> Self {
        RuleSpec {
            variants: ALL_VARIANTS.to_vec(),
            digit_max: 100,
            years: None,
            dates: false,
        }
    }
}

impl RuleSpec {
    pub fn preset(p: Preset) -> Self {
        match p {
            Preset::Dict => RuleSpec {
                variants: ALL_VARIANTS.to_vec(),
                digit_max: 0,
                years: None,
                dates: false,
            },
            Preset::Basic => RuleSpec {
                variants: ALL_VARIANTS.to_vec(),
                digit_max: 100,
                years: None,
                dates: false,
            },
            Preset::Full => RuleSpec {
                variants: ALL_VARIANTS.to_vec(),
                digit_max: 10_000,
                years: Some((1900, 2099)),
                dates: false,
            },
            Preset::Wide => RuleSpec {
                variants: WIDE_VARIANTS.to_vec(),
                digit_max: 10_000,
                years: Some((1900, 2099)),
                dates: false,
            },
        }
    }

    /// 每个词的候选数（不含掩码）。展开型变体按宽度计。
    pub fn per_word(&self) -> u64 {
        let year_n = match self.years {
            Some((a, b)) => (b - a + 1) as u64,
            None => 0,
        };
        self.variants.iter().map(|v| v.width()).sum::<u64>() + self.digit_max as u64 + year_n
    }

    /// 外部规则文件解析：行式 `key = value`，`#` 起注释，空行忽略。
    ///
    /// ```text
    /// # 只认这三个键；缺的键取默认（全变体 / 100 / 无年份）
    /// variants  = dict, lower, upper, cap, rev, dup, leet
    /// digit_max = 10000
    /// years     = 1900-2099      # 或 years = off
    /// ```
    ///
    /// 未知键、未知变体、重复变体、越界区间一律报错——不静默取默认。
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut spec = RuleSpec {
            variants: Vec::new(),
            digit_max: 100,
            years: None,
            dates: false,
        };
        let mut seen_variants = false;
        for (no, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("第 {} 行缺少 '='：{}", no + 1, raw.trim()))?;
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "variants" => {
                    if seen_variants {
                        return Err(format!("第 {} 行：variants 重复定义", no + 1));
                    }
                    seen_variants = true;
                    let mut out = Vec::new();
                    let mut dup = HashSet::new();
                    for part in val.split(',') {
                        let p = part.trim();
                        if p.is_empty() {
                            return Err(format!("第 {} 行：变体列表里有空项", no + 1));
                        }
                        let var = Variant::parse(p)
                            .ok_or_else(|| format!("第 {} 行：未知变体 {}", no + 1, p))?;
                        if !dup.insert(var.name()) {
                            return Err(format!("第 {} 行：变体 {} 重复", no + 1, p));
                        }
                        out.push(var);
                    }
                    if out.is_empty() {
                        return Err(format!("第 {} 行：变体列表为空", no + 1));
                    }
                    spec.variants = out;
                }
                "digit_max" => {
                    let n: u32 = val
                        .parse()
                        .map_err(|_| format!("第 {} 行：digit_max 需要非负整数", no + 1))?;
                    if n > 10_000_000 {
                        return Err(format!("第 {} 行：digit_max {} 超过 1e7 上限", no + 1, n));
                    }
                    spec.digit_max = n;
                }
                "dates" => {
                    let m = val.trim();
                    spec.dates = match m {
                        "on" => true,
                        "off" => false,
                        _ => return Err(format!("第 {} 行：dates 只接受 on / off", no + 1)),
                    }
                }
                "years" => {
                    if val.eq_ignore_ascii_case("off") || val == "0" {
                        spec.years = None;
                    } else {
                        let (a, b) = val
                            .split_once('-')
                            .ok_or_else(|| format!("第 {} 行：years 需要 a-b 或 off", no + 1))?;
                        let a: u32 = a
                            .trim()
                            .parse()
                            .map_err(|_| format!("第 {} 行：years 起点不是整数", no + 1))?;
                        let b: u32 = b
                            .trim()
                            .parse()
                            .map_err(|_| format!("第 {} 行：years 终点不是整数", no + 1))?;
                        if !(1000..=9999).contains(&a) || !(1000..=9999).contains(&b) || a > b {
                            return Err(format!("第 {} 行：years 区间非法 {}", no + 1, val));
                        }
                        spec.years = Some((a, b));
                    }
                }
                other => return Err(format!("第 {} 行：未知键 {}", no + 1, other)),
            }
        }
        if !seen_variants {
            spec.variants = ALL_VARIANTS.to_vec();
        }
        Ok(spec)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// 纯字典 + 7 个变体，不追加数字/年份（负结果对照基线）
    Dict,
    /// 字典 + 轻变异（后缀数字 0..100）
    Basic,
    /// 字典 + 重变异（后缀数字 0..10000 + 年份 1900..2099）
    Full,
    /// Full + 三个展开型变体（符号后缀、符号+数字、四位补零数字）
    Wide,
}

impl Preset {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dict" => Some(Preset::Dict),
            "basic" => Some(Preset::Basic),
            "full" => Some(Preset::Full),
            "wide" => Some(Preset::Wide),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Preset::Dict => "dict",
            Preset::Basic => "basic",
            Preset::Full => "full",
            Preset::Wide => "wide",
        }
    }
}

/// 候选的枚举顺序。`Word` 按词逐个走完全部规则（旧口径）；`Class` 按规则类别铺开——
/// 先所有词的纯字典变体，再按数字从小到大、年份从新到旧，最后掩码。
/// `Rank` 在 `Class` 上再按「尾巴常见度」重排：短数字 → 年份 → 符号类 → 四位数字 → 补零四位。
///
/// 三种顺序都只重排、不生成新候选，候选多重集合与 `Word` 完全相同，
/// 所以 `estimate()` 不变，变的只是「命中前猜了几个」。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Word,
    Class,
    Rank,
    /// 参数化排序：块的先后与词内顺序都由 `ScoreModel` 决定（`--score <权重文件>`）。
    Score,
    /// 候选级特征打分：逐候选算分（年份尾巴、常见数字、大小写形态、重复串…）后重排。
    Feature,
}

impl Order {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "word" => Some(Order::Word),
            "class" => Some(Order::Class),
            "rank" => Some(Order::Rank),
            "score" => Some(Order::Score),
            "feature" => Some(Order::Feature),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Order::Word => "word",
            Order::Class => "class",
            Order::Rank => "rank",
            Order::Score => "score",
            Order::Feature => "feature",
        }
    }
}

pub struct Rules {
    pub words: Vec<String>,
    pub spec: RuleSpec,
    pub mask: Option<String>,
    pub order: Order,
}

impl Rules {
    pub fn load(
        path: &Path,
        spec: RuleSpec,
        mask: Option<String>,
        order: Order,
    ) -> std::io::Result<Self> {
        let text = fs::read_to_string(path)?;
        let mut seen = HashSet::new();
        let mut words = Vec::new();
        for line in text.lines() {
            let w = line.trim();
            if w.is_empty() || w.starts_with('#') {
                continue;
            }
            if seen.insert(w.to_string()) {
                words.push(w.to_string());
            }
        }
        Ok(Rules {
            words,
            spec,
            mask,
            order,
        })
    }

    /// 候选总数上界（用于预算规划，不做分配）。与枚举顺序无关。
    pub fn estimate(&self) -> u64 {
        let mut total = (self.words.len() as u64).saturating_mul(self.spec.per_word());
        if let Some(m) = &self.mask {
            total = total.saturating_add(mask_space(m).unwrap_or(0));
        }
        total
    }

    /// 逐条产出候选；`f` 返回 false 即停止。返回实际尝试数。
    pub fn for_each<F>(&self, mut f: F) -> u64
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        match self.order {
            Order::Word => self.for_each_by_word(&mut f),
            Order::Class => self.for_each_by_class(&mut f),
            Order::Rank => self.for_each_by_rank(&mut f),
            // 没带模型时退回固定块序；带模型走 for_each_scored。
            Order::Score => self.for_each_by_rank(&mut f),
            Order::Feature => self.for_each_by_feature(&mut f),
        }
    }

    /// 逐候选打分再重排：先按 `rank` 铺一遍（保证候选集合、去重口径与其它顺序一致），
    /// 把每个候选连同分数收下来，按「分数降序、枚举位次升序」排好后逐条试。
    /// 只重排、不增删——候选多重集合与 `word` / `class` / `rank` 完全相同。
    /// 候选级排序的全量序列。只取决于词表与规则、与目标无关，整轮审计算一次即可。
    pub fn feature_order(&self) -> Vec<(String, &'static str)> {
        let mut cands: Vec<(i64, u32, &'static str, String)> = Vec::new();
        let mut idx = 0u32;
        self.for_each_by_rank(&mut |s: &str, r: &'static str| {
            cands.push((crate::feature::score(s), idx, r, s.to_string()));
            idx += 1;
            true
        });
        cands.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        cands.into_iter().map(|(_, _, r, s)| (s, r)).collect()
    }

    fn for_each_by_feature<F>(&self, f: &mut F) -> u64
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        let mut tries = 0u64;
        for (s, r) in self.feature_order() {
            tries += 1;
            if !f(&s, r) {
                return tries;
            }
        }
        tries
    }

    fn for_each_by_word<F>(&self, f: &mut F) -> u64
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        let mut tries = 0u64;
        for w in &self.words {
            for var in self.spec.variants.iter().filter(|v| !v.is_expansion()) {
                tries += 1;
                if !f(&var.render(w), var.name()) {
                    return tries;
                }
            }

            for n in 0..self.spec.digit_max {
                tries += 1;
                let s = format!("{}{}", w, n);
                if !f(&s, "rule:digits") {
                    return tries;
                }
            }

            if let Some((a, b)) = self.spec.years {
                for y in a..=b {
                    tries += 1;
                    let s = format!("{}{}", w, y);
                    if !f(&s, "rule:year") {
                        return tries;
                    }
                }
            }

            for var in &self.spec.variants {
                if var.is_expansion() && !emit_expansion(w, *var, f, &mut tries) {
                    return tries;
                }
            }
        }

        if !self.emit_globals(f, &mut tries) {
            return tries;
        }
        tries
    }

    /// 全局块（不随词展开）：日期、掩码。
    fn emit_globals<F>(&self, f: &mut F, tries: &mut u64) -> bool
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        if !crate::date::emit(&self.spec, f, tries) {
            return false;
        }
        if let Some(m) = &self.mask {
            *tries += mask_for_each(m, f);
        }
        true
    }

    /// 按规则类别铺开：数字从小到大、年份从新到旧。候选集合与 `Word` 相同。
    fn for_each_by_class<F>(&self, f: &mut F) -> u64
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        let mut tries = 0u64;
        for var in self.spec.variants.iter().filter(|v| !v.is_expansion()) {
            for w in &self.words {
                tries += 1;
                if !f(&var.render(w), var.name()) {
                    return tries;
                }
            }
        }

        for n in 0..self.spec.digit_max {
            for w in &self.words {
                tries += 1;
                let s = format!("{}{}", w, n);
                if !f(&s, "rule:digits") {
                    return tries;
                }
            }
        }

        if let Some((a, b)) = self.spec.years {
            for y in (a..=b).rev() {
                for w in &self.words {
                    tries += 1;
                    let s = format!("{}{}", w, y);
                    if !f(&s, "rule:year") {
                        return tries;
                    }
                }
            }
        }

        for var in self.spec.variants.iter().filter(|v| v.is_expansion()) {
            for w in &self.words {
                if !emit_expansion(w, *var, f, &mut tries) {
                    return tries;
                }
            }
        }

        if !self.emit_globals(f, &mut tries) {
            return tries;
        }
        tries
    }

    /// 按「尾巴常见度」重排：单串变体 → 1/2/3 位数字 → 年份 → 符号类 → 四位数字 → 补零四位 → 掩码。
    ///
    /// 与 `Class` 的唯一区别是块的先后：候选多重集合不变（同样的块各枚举一次，只是顺序不同），
    /// 所以 J7 的集合比对仍然成立。`Rank` 是 M1 的第二个确定性基线，不含任何训练参数。
    fn for_each_by_rank<F>(&self, f: &mut F) -> u64
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        let mut tries = 0u64;

        for var in self.spec.variants.iter().filter(|v| !v.is_expansion()) {
            for w in &self.words {
                tries += 1;
                if !f(&var.render(w), var.name()) {
                    return tries;
                }
            }
        }

        // 短数字尾巴：1 位 / 2 位 / 3 位，各占一块，块内跨词。
        for (lo, hi) in [(0u32, 10u32), (10, 100), (100, 1_000)] {
            for n in lo..hi.min(self.spec.digit_max) {
                for w in &self.words {
                    tries += 1;
                    let s = format!("{}{}", w, n);
                    if !f(&s, "rule:digits") {
                        return tries;
                    }
                }
            }
        }

        if let Some((a, b)) = self.spec.years {
            for y in (a..=b).rev() {
                for w in &self.words {
                    tries += 1;
                    let s = format!("{}{}", w, y);
                    if !f(&s, "rule:year") {
                        return tries;
                    }
                }
            }
        }

        // 符号类尾巴（11 + 110 个候选）排在四位数字之前。
        for var in self
            .spec
            .variants
            .iter()
            .filter(|v| matches!(v, Variant::Symbol | Variant::SepDigit))
        {
            for w in &self.words {
                if !emit_expansion(w, *var, f, &mut tries) {
                    return tries;
                }
            }
        }

        for n in 1_000..self.spec.digit_max {
            for w in &self.words {
                tries += 1;
                let s = format!("{}{}", w, n);
                if !f(&s, "rule:digits") {
                    return tries;
                }
            }
        }

        for var in self
            .spec
            .variants
            .iter()
            .filter(|v| matches!(v, Variant::Pad4))
        {
            for w in &self.words {
                if !emit_expansion(w, *var, f, &mut tries) {
                    return tries;
                }
            }
        }

        if !self.emit_globals(f, &mut tries) {
            return tries;
        }
        tries
    }

    /// 按 `ScoreModel` 排序：块权重降序（同权重按 `rank` 的块序），块内词按频率降序。
    pub fn for_each_scored<F>(&self, f: &mut F, model: &ScoreModel) -> u64
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        let words = self.words_by_freq(model);
        let mut blocks = blocks();
        blocks.sort_by(|a, b| {
            let wa = model.weight(a.key());
            let wb = model.weight(b.key());
            wb.partial_cmp(&wa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.rank().cmp(&b.rank()))
        });
        let mut tries = 0u64;
        for block in &blocks {
            if !self.emit_block(block, &words, f, &mut tries) {
                return tries;
            }
        }
        tries
    }

    fn words_by_freq(&self, model: &ScoreModel) -> Vec<&String> {
        let mut ws: Vec<(usize, &String)> = self.words.iter().enumerate().collect();
        ws.sort_by(|a, b| {
            let fa = model.freq.get(a.1.as_str()).copied().unwrap_or(0);
            let fb = model.freq.get(b.1.as_str()).copied().unwrap_or(0);
            fb.cmp(&fa).then(a.0.cmp(&b.0))
        });
        ws.into_iter().map(|(_, w)| w).collect()
    }

    fn emit_block<F>(&self, block: &Block, words: &[&String], f: &mut F, tries: &mut u64) -> bool
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        match block {
            Block::Variant(v) => {
                if !self.spec.variants.contains(v) {
                    return true;
                }
                for w in words {
                    *tries += 1;
                    if !f(&v.render(w), v.name()) {
                        return false;
                    }
                }
            }
            Block::Digits(lo, hi) => {
                for n in crate::digit_order::iter(*lo, (*hi).min(self.spec.digit_max)) {
                    for w in words {
                        *tries += 1;
                        let s = format!("{}{}", w, n);
                        if !f(&s, "rule:digits") {
                            return false;
                        }
                    }
                }
            }
            Block::Year => {
                if let Some((a, b)) = self.spec.years {
                    for y in (a..=b).rev() {
                        for w in words {
                            *tries += 1;
                            let s = format!("{}{}", w, y);
                            if !f(&s, "rule:year") {
                                return false;
                            }
                        }
                    }
                }
            }
            Block::Date => return crate::date::emit(&self.spec, f, tries),
            Block::Symbol | Block::Sep | Block::Pad4 => {
                let var = match block {
                    Block::Symbol => Variant::Symbol,
                    Block::Sep => Variant::SepDigit,
                    _ => Variant::Pad4,
                };
                if !self.spec.variants.contains(&var) {
                    return true;
                }
                for w in words {
                    if !emit_expansion(w, var, f, tries) {
                        return false;
                    }
                }
            }
            Block::Mask => {
                if let Some(m) = &self.mask {
                    *tries += mask_for_each(m, f);
                }
            }
        }
        true
    }
}

/// 打分排序支持的块键。缺省的键按 0 处理（同权重退回 `rank` 的块序）。
pub const SCORE_KEYS: [&str; 17] = [
    "v:dict", "v:lower", "v:upper", "v:cap", "v:rev", "v:dup", "v:leet", "d1", "d2", "d3", "year",
    "symbol", "sep", "d4", "pad4", "mask", "date",
];

#[derive(Clone, Copy)]
enum Block {
    Variant(Variant),
    Digits(u32, u32),
    Year,
    Date,
    Symbol,
    Sep,
    Pad4,
    Mask,
}

fn blocks() -> Vec<Block> {
    let mut out = Vec::with_capacity(16);
    for v in ALL_VARIANTS {
        out.push(Block::Variant(v));
    }
    out.push(Block::Digits(0, 10));
    out.push(Block::Digits(10, 100));
    out.push(Block::Digits(100, 1_000));
    out.push(Block::Year);
    out.push(Block::Date);
    out.push(Block::Symbol);
    out.push(Block::Sep);
    out.push(Block::Digits(1_000, 10_000));
    out.push(Block::Pad4);
    out.push(Block::Mask);
    out
}

impl Block {
    fn key(self) -> &'static str {
        match self {
            Block::Variant(v) => match v {
                Variant::Dict => "v:dict",
                Variant::Lower => "v:lower",
                Variant::Upper => "v:upper",
                Variant::Cap => "v:cap",
                Variant::Rev => "v:rev",
                Variant::Dup => "v:dup",
                Variant::Leet => "v:leet",
                _ => "v:dict",
            },
            Block::Digits(0, 10) => "d1",
            Block::Digits(10, 100) => "d2",
            Block::Digits(100, 1_000) => "d3",
            Block::Digits(_, _) => "d4",
            Block::Year => "year",
            Block::Date => "date",
            Block::Symbol => "symbol",
            Block::Sep => "sep",
            Block::Pad4 => "pad4",
            Block::Mask => "mask",
        }
    }

    fn rank(self) -> u32 {
        match self {
            Block::Variant(v) => match v {
                Variant::Dict => 0,
                Variant::Lower => 1,
                Variant::Upper => 2,
                Variant::Cap => 3,
                Variant::Rev => 4,
                Variant::Dup => 5,
                Variant::Leet => 6,
                _ => 0,
            },
            Block::Digits(0, 10) => 10,
            Block::Digits(10, 100) => 11,
            Block::Digits(100, 1_000) => 12,
            Block::Year | Block::Date => 13,
            Block::Symbol => 14,
            Block::Sep => 15,
            Block::Digits(_, _) => 16,
            Block::Pad4 => 17,
            Block::Mask => 18,
        }
    }
}

/// 块权重 + 词频。两者都只影响顺序，不改变候选集合。
#[derive(Clone, Debug, Default)]
pub struct ScoreModel {
    pub weights: HashMap<String, f64>,
    pub freq: HashMap<String, u64>,
}

impl ScoreModel {
    pub fn weight(&self, key: &str) -> f64 {
        self.weights.get(key).copied().unwrap_or(0.0)
    }

    /// 权重文件：行式 `块键 = 非负浮点`，`#` 起注释。未知键报错，不静默忽略。
    pub fn parse_weights(text: &str) -> Result<HashMap<String, f64>, String> {
        let mut out = HashMap::new();
        for (no, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("第 {} 行缺少 '='：{}", no + 1, line))?;
            let key = k.trim();
            if !SCORE_KEYS.contains(&key) {
                return Err(format!("第 {} 行：未知块键 {}", no + 1, key));
            }
            let w: f64 = v
                .trim()
                .parse()
                .map_err(|_| format!("第 {} 行：权重不是数字", no + 1))?;
            if !w.is_finite() || w < 0.0 {
                return Err(format!("第 {} 行：权重必须是非负有限数", no + 1));
            }
            out.insert(key.to_string(), w);
        }
        Ok(out)
    }

    /// 词频文件：一行 `词 频次`（空白分隔），`#` 起注释；重复取最大。
    pub fn parse_freq(text: &str) -> HashMap<String, u64> {
        let mut out: HashMap<String, u64> = HashMap::new();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.rsplitn(2, char::is_whitespace);
            let n: u64 = match parts.next().and_then(|s| s.trim().parse().ok()) {
                Some(n) => n,
                None => continue,
            };
            let word = match parts.next() {
                Some(w) => w.trim(),
                None => continue,
            };
            if word.is_empty() {
                continue;
            }
            let e = out.entry(word.to_string()).or_insert(0);
            if n > *e {
                *e = n;
            }
        }
        out
    }
}

/// 展开型变体：一个词产出 `width()` 个候选。
fn emit_expansion<F>(w: &str, var: Variant, f: &mut F, tries: &mut u64) -> bool
where
    F: FnMut(&str, &'static str) -> bool,
{
    match var {
        Variant::Symbol => {
            for c in SYMBOLS.chars() {
                *tries += 1;
                if !f(&format!("{}{}", w, c), var.name()) {
                    return false;
                }
            }
        }
        Variant::SepDigit => {
            for c in SYMBOLS.chars() {
                for d in 0..10u32 {
                    *tries += 1;
                    if !f(&format!("{}{}{}", w, c, d), var.name()) {
                        return false;
                    }
                }
            }
        }
        Variant::Pad4 => {
            for n in 0..10_000u32 {
                *tries += 1;
                if !f(&format!("{}{:04}", w, n), var.name()) {
                    return false;
                }
            }
        }
        _ => {}
    }
    true
}

fn leetify(w: &str) -> String {
    let mut s = String::with_capacity(w.len());
    for c in w.chars() {
        s.push(match c {
            'a' | 'A' => '@',
            'e' | 'E' => '3',
            'i' | 'I' => '1',
            'o' | 'O' => '0',
            's' | 'S' => '$',
            _ => c,
        });
    }
    s
}

pub enum Slot {
    One(char),
    Set(Vec<char>),
}

pub fn mask_slots(pattern: &str) -> Option<Vec<Slot>> {
    let mut slots = Vec::new();
    let mut it = pattern.chars();
    while let Some(c) = it.next() {
        if c == '?' {
            let t = it.next()?;
            let set: Vec<char> = match t {
                'l' => ('a'..='z').collect(),
                'u' => ('A'..='Z').collect(),
                'd' => ('0'..='9').collect(),
                's' => "!@#$%^&*()-_=+[]{};:,.?/".chars().collect(),
                _ => return None,
            };
            slots.push(Slot::Set(set));
        } else {
            slots.push(Slot::One(c));
        }
    }
    if slots.is_empty() {
        return None;
    }
    Some(slots)
}

/// 掩码空间大小；非法模式返回 None。
pub fn mask_space(pattern: &str) -> Option<u64> {
    let slots = mask_slots(pattern)?;
    let mut n = 1u64;
    for s in &slots {
        if let Slot::Set(v) = s {
            n = n.saturating_mul(v.len() as u64);
        }
    }
    Some(n)
}

fn mask_for_each<F>(pattern: &str, f: &mut F) -> u64
where
    F: FnMut(&str, &'static str) -> bool,
{
    let slots = match mask_slots(pattern) {
        Some(s) => s,
        None => return 0,
    };
    let mut tries = 0u64;
    let mut buf = String::new();

    fn rec<F>(slots: &[Slot], idx: usize, buf: &mut String, f: &mut F, tries: &mut u64) -> bool
    where
        F: FnMut(&str, &'static str) -> bool,
    {
        if idx == slots.len() {
            *tries += 1;
            return f(buf, "rule:mask");
        }
        match &slots[idx] {
            Slot::One(c) => {
                buf.push(*c);
                let go = rec(slots, idx + 1, buf, f, tries);
                buf.pop();
                go
            }
            Slot::Set(v) => {
                for &c in v {
                    buf.push(c);
                    if !rec(slots, idx + 1, buf, f, tries) {
                        buf.pop();
                        return false;
                    }
                    buf.pop();
                }
                true
            }
        }
    }

    rec(&slots, 0, &mut buf, f, &mut tries);
    tries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(words: &[&str], preset: Preset) -> Rules {
        Rules {
            words: words.iter().map(|s| s.to_string()).collect(),
            spec: RuleSpec::preset(preset),
            mask: None,
            order: Order::Word,
        }
    }

    #[test]
    fn class_order_same_candidates_same_count() {
        let spec =
            RuleSpec::parse("variants = dict, cap\ndigit_max = 2\nyears = 1900-1901\n").unwrap();
        let mk = |order| Rules {
            words: vec!["a".to_string(), "b".to_string()],
            spec: spec.clone(),
            mask: None,
            order,
        };
        let mut word = Vec::new();
        let mut class = Vec::new();
        let nw = mk(Order::Word).for_each(|s, v| {
            word.push((s.to_string(), v));
            true
        });
        let nc = mk(Order::Class).for_each(|s, v| {
            class.push((s.to_string(), v));
            true
        });
        assert_eq!(nw, nc);
        assert_eq!(nc, spec.per_word() * 2);
        word.sort();
        class.sort();
        assert_eq!(word, class, "两种顺序的候选集合必须完全相同");
    }

    #[test]
    fn class_order_spreads_by_rule_first() {
        let r = Rules {
            words: vec!["a".to_string(), "b".to_string()],
            spec: RuleSpec::preset(Preset::Dict),
            mask: None,
            order: Order::Class,
        };
        let mut seen = Vec::new();
        r.for_each(|s, v| {
            seen.push((s.to_string(), v));
            true
        });
        assert_eq!(seen[0], ("a".to_string(), "dict"));
        assert_eq!(seen[1], ("b".to_string(), "dict"));
        assert_eq!(seen[2], ("a".to_string(), "dict:lower"));
        assert_eq!(seen[3], ("b".to_string(), "dict:lower"));
    }

    #[test]
    fn class_order_years_newest_first() {
        let spec = RuleSpec::parse("variants = dict\ndigit_max = 0\nyears = 1990-1992\n").unwrap();
        let r = Rules {
            words: vec!["w".to_string()],
            spec,
            mask: None,
            order: Order::Class,
        };
        let mut seen = Vec::new();
        r.for_each(|s, v| {
            seen.push((s.to_string(), v));
            true
        });
        assert_eq!(seen[1].0, "w1992");
        assert_eq!(seen[2].0, "w1991");
        assert_eq!(seen[3].0, "w1990");
    }

    #[test]
    fn rank_order_same_candidates_same_count() {
        let mut sets = Vec::new();
        for order in [Order::Word, Order::Class, Order::Rank] {
            let r = Rules {
                words: vec!["a".to_string(), "b".to_string()],
                spec: RuleSpec::preset(Preset::Wide),
                mask: None,
                order,
            };
            let mut seen = Vec::new();
            let n = r.for_each(|s, v| {
                seen.push((s.to_string(), v));
                true
            });
            assert_eq!(n, RuleSpec::preset(Preset::Wide).per_word() * 2);
            seen.sort();
            sets.push(seen);
        }
        assert_eq!(sets[0], sets[1], "rank 与 word 的候选集合必须完全相同");
        assert_eq!(sets[1], sets[2], "rank 与 class 的候选集合必须完全相同");
    }

    #[test]
    fn rank_matches_class_across_specs() {
        // 三个分块边界：没有数字尾巴 / 尾巴只到两位 / 满额四位 + 年份窗口。
        let specs = vec![
            RuleSpec::parse("variants = dict\ndigit_max = 0\nyears = 1990-1992\n").unwrap(),
            RuleSpec::parse("variants = dict\ndigit_max = 100\nyears = 1990-1995\n").unwrap(),
            RuleSpec::preset(Preset::Full),
        ];
        for (i, spec) in specs.into_iter().enumerate() {
            let mut sets = Vec::new();
            for order in [Order::Class, Order::Rank] {
                let r = Rules {
                    words: vec!["w".to_string()],
                    spec: spec.clone(),
                    mask: None,
                    order,
                };
                let mut seen = Vec::new();
                let n = r.for_each(|s, _| {
                    seen.push(s.to_string());
                    true
                });
                assert_eq!(n, spec.per_word());
                seen.sort();
                sets.push(seen);
            }
            assert_eq!(
                sets[0], sets[1],
                "第 {i} 组规格下 rank 与 class 的候选集合必须相同"
            );
        }
    }

    #[test]
    fn rank_order_puts_short_tails_first() {
        let r = Rules {
            words: vec!["w".to_string()],
            spec: RuleSpec::preset(Preset::Wide),
            mask: None,
            order: Order::Rank,
        };
        let mut seen = Vec::new();
        r.for_each(|s, v| {
            seen.push((s.to_string(), v));
            true
        });
        let pos = |needle: &str| seen.iter().position(|(s, _)| s == needle).unwrap();
        assert_eq!(seen[7].0, "w0", "七个单串变体之后立刻是 1 位数字");
        assert!(pos("w1999") < pos("w1000"), "年份块在四位数字块之前");
        assert!(pos("w!") < pos("w1000"), "符号尾巴在四位数字之前");
        assert!(pos("w1000") < pos("w0001"), "四位数字在补零四位之前");
    }

    #[test]
    fn feature_order_only_reorders() {
        // J7：候选级打分只改顺序，候选集合与 class 必须逐条相同。
        let mut sets = Vec::new();
        for order in [Order::Class, Order::Feature] {
            let r = Rules {
                words: vec!["tiger".to_string(), "maple".to_string()],
                spec: RuleSpec::preset(Preset::Basic),
                mask: None,
                order,
            };
            let mut seen = Vec::new();
            r.for_each(|s, _| {
                seen.push(s.to_string());
                true
            });
            seen.sort();
            sets.push(seen);
        }
        assert_eq!(sets[0], sets[1], "feature 的候选集合必须与 class 相同");
    }

    #[test]
    fn feature_order_puts_likely_candidates_first() {
        let r = Rules {
            words: vec![
                "tiger".to_string(),
                "maple".to_string(),
                "coral".to_string(),
            ],
            spec: RuleSpec::preset(Preset::Full),
            mask: None,
            order: Order::Feature,
        };
        let mut seen = Vec::new();
        r.for_each(|s, _| {
            seen.push(s.to_string());
            true
        });
        let pos = |n: &str| seen.iter().position(|s| s == n).unwrap();
        assert!(
            pos("tiger123") < pos("tiger457"),
            "常见尾巴要排在随机数字前"
        );
        assert!(
            pos("tiger1987") < pos("tiger7341"),
            "年份尾巴要排在随机四位前"
        );
    }

    #[test]
    fn score_model_parse_rejects_bad_input() {
        assert!(ScoreModel::parse_weights("d1 = 1.0\nv:cap = 0.5\n").is_ok());
        assert!(ScoreModel::parse_weights("nope = 1.0\n").is_err());
        assert!(ScoreModel::parse_weights("d1 = -1\n").is_err());
        assert!(ScoreModel::parse_weights("d1 = NaN\n").is_err());
        let f = ScoreModel::parse_freq("alpha\t3\nbeta 5\n# 注释\n");
        assert_eq!(f.get("alpha"), Some(&3));
        assert_eq!(f.get("beta"), Some(&5));
    }

    #[test]
    fn scored_order_same_candidates_and_respects_weights() {
        let mut model = ScoreModel::default();
        model.weights.insert("d1".to_string(), 5.0);
        model.freq.insert("b".to_string(), 9);
        let spec = RuleSpec::preset(Preset::Wide);
        let r = Rules {
            words: vec!["a".to_string(), "b".to_string()],
            spec: spec.clone(),
            mask: None,
            order: Order::Score,
        };
        let mut seen = Vec::new();
        let n = r.for_each_scored(
            &mut |s, v| {
                seen.push((s.to_string(), v));
                true
            },
            &model,
        );
        assert_eq!(n, spec.per_word() * 2);
        // d1 块内 1 号后缀在频次序最前，b 词频高，故首条是 b1（后阶层序，见 §14）。
        assert_eq!(seen[0].0, "b1", "权重最高的 d1 块先走，块内 b 频率高");

        let mut scored: Vec<String> = seen.iter().map(|(s, _)| s.clone()).collect();
        scored.sort();
        let c = Rules {
            words: vec!["a".to_string(), "b".to_string()],
            spec,
            mask: None,
            order: Order::Class,
        };
        let mut class = Vec::new();
        c.for_each(|s, _| {
            class.push(s.to_string());
            true
        });
        class.sort();
        assert_eq!(scored, class, "打分排序的候选集合必须与 class 相同");
    }

    #[test]
    fn wide_preset_counts_and_expansions() {
        let spec = RuleSpec::preset(Preset::Wide);
        assert_eq!(spec.variants.len(), 10);
        assert_eq!(spec.per_word(), 7 + 11 + 110 + 10_000 + 10_000 + 200);
        let r = Rules {
            words: vec!["w".to_string()],
            spec: spec.clone(),
            mask: None,
            order: Order::Word,
        };
        let mut n = 0u64;
        r.for_each(|_, _| {
            n += 1;
            true
        });
        assert_eq!(n, spec.per_word());
    }

    #[test]
    fn expansion_variants_emit_expected_families() {
        let spec =
            RuleSpec::parse("variants = symbol, sep, pad4\ndigit_max = 0\nyears = off\n").unwrap();
        let r = Rules {
            words: vec!["ab".to_string()],
            spec: spec.clone(),
            mask: None,
            order: Order::Word,
        };
        let mut by_via = std::collections::HashMap::new();
        let n = r.for_each(|_, v| {
            *by_via.entry(v).or_insert(0u64) += 1;
            true
        });
        assert_eq!(n, 11 + 110 + 10_000);
        assert_eq!(by_via.get("rule:symbol"), Some(&11));
        assert_eq!(by_via.get("rule:sep"), Some(&110));
        assert_eq!(by_via.get("rule:pad4"), Some(&10_000));
    }

    #[test]
    fn count_matches_estimate_dict_only() {
        let r = rules(&["alpha", "beta", "gamma"], Preset::Dict);
        assert_eq!(r.estimate(), 3 * 7);
    }

    #[test]
    fn count_matches_estimate_basic() {
        let r = rules(&["alpha", "beta"], Preset::Basic);
        let mut n = 0u64;
        r.for_each(|_, _| {
            n += 1;
            true
        });
        assert_eq!(n, r.estimate());
        assert_eq!(n, 2 * (7 + 100));
    }

    #[test]
    fn count_matches_estimate_full() {
        let r = rules(&["x"], Preset::Full);
        assert_eq!(r.estimate(), 7 + 10_000 + 200);
    }

    #[test]
    fn preset_specs_match_presets() {
        for p in [Preset::Dict, Preset::Basic, Preset::Full] {
            let s = RuleSpec::preset(p);
            assert_eq!(s.variants.len(), 7);
            assert_eq!(s.per_word(), rules(&["w"], p).estimate());
            let _ = p.name();
        }
    }

    #[test]
    fn rules_file_full_equals_preset_full() {
        let text = "variants = dict, lower, upper, cap, rev, dup, leet\n\
                    digit_max = 10000\n\
                    years = 1900-2099\n";
        let spec = RuleSpec::parse(text).unwrap();
        assert_eq!(spec, RuleSpec::preset(Preset::Full));
        assert_eq!(spec.per_word(), 7 + 10_000 + 200);
    }

    #[test]
    fn rules_file_defaults_and_off() {
        let spec = RuleSpec::parse("# 空文件也合法\nyears = off\n").unwrap();
        assert_eq!(spec.variants.len(), 7);
        assert_eq!(spec.digit_max, 100);
        assert_eq!(spec.years, None);
    }

    #[test]
    fn rules_file_rejects_bad_input() {
        assert!(RuleSpec::parse("bogus = 1\n").is_err());
        assert!(RuleSpec::parse("variants = dict, nope\n").is_err());
        assert!(RuleSpec::parse("variants = dict, dict\n").is_err());
        assert!(RuleSpec::parse("years = 2099-1900\n").is_err());
        assert!(RuleSpec::parse("years = 1900\n").is_err());
        assert!(RuleSpec::parse("digit_max = -1\n").is_err());
        assert!(RuleSpec::parse("digit_max = 10000001\n").is_err());
        assert!(RuleSpec::parse("variants = dict\nvariants = cap\n").is_err());
    }

    #[test]
    fn custom_spec_generation_respects_switch() {
        let spec =
            RuleSpec::parse("variants = dict, cap\ndigit_max = 3\nyears = 1900-1901\n").unwrap();
        let r = Rules {
            words: vec!["ab".to_string()],
            spec: spec.clone(),
            mask: None,
            order: Order::Word,
        };
        let mut seen = Vec::new();
        let n = r.for_each(|s, via| {
            seen.push((s.to_string(), via));
            true
        });
        assert_eq!(n, spec.per_word());
        assert_eq!(seen[0].1, "dict");
        assert_eq!(seen[1].1, "dict:cap");
        assert_eq!(seen[2].1, "rule:digits");
        assert_eq!(seen[2].0, "ab0");
        assert_eq!(seen[3].0, "ab1");
        assert_eq!(seen[4].0, "ab2");
        assert_eq!(seen[5].0, "ab1900");
        assert_eq!(seen[6].0, "ab1901");
    }

    #[test]
    fn mask_space_math() {
        assert_eq!(mask_space("?l?l?d?d"), Some(26 * 26 * 10 * 10));
        assert_eq!(mask_space("?d?d"), Some(100));
        assert_eq!(mask_space("abc?"), None);
    }

    #[test]
    fn mask_enumeration_is_complete() {
        let mut buf = String::new();
        let mut f = |s: &str, _| {
            buf.push_str(s);
            buf.push(',');
            true
        };
        let tries = mask_for_each("?d?d", &mut f);
        assert_eq!(tries, 100);
        assert!(buf.starts_with("00,01,"));
    }
}
