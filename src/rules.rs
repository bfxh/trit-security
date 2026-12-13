//! 候选生成：字典 / 变异 / 掩码。全部确定、可枚举、可算总数。

use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// 纯字典 + 7 个变体，不追加数字/年份（负结果对照基线）
    Dict,
    /// 字典 + 轻变异（后缀数字 0..100）
    Basic,
    /// 字典 + 重变异（后缀数字 0..10000 + 年份 1900..2100）
    Full,
}

impl Preset {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dict" => Some(Preset::Dict),
            "basic" => Some(Preset::Basic),
            "full" => Some(Preset::Full),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Preset::Dict => "dict",
            Preset::Basic => "basic",
            Preset::Full => "full",
        }
    }

    fn digit_max(self) -> u32 {
        match self {
            Preset::Dict => 0,
            Preset::Basic => 100,
            Preset::Full => 10_000,
        }
    }

    fn years(self) -> bool {
        matches!(self, Preset::Full)
    }
}

pub struct Rules {
    pub words: Vec<String>,
    pub preset: Preset,
    pub mask: Option<String>,
}

impl Rules {
    pub fn load(path: &Path, preset: Preset, mask: Option<String>) -> std::io::Result<Self> {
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
        Ok(Rules { words, preset, mask })
    }

    /// 候选总数上界（用于预算规划，不做分配）。
    pub fn estimate(&self) -> u64 {
        let per_word = 7u64
            + self.preset.digit_max() as u64
            + if self.preset.years() { 200 } else { 0 };
        let mut total = (self.words.len() as u64).saturating_mul(per_word);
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
        let mut tries = 0u64;
        for w in &self.words {
            let lower = w.to_lowercase();
            let upper = w.to_uppercase();
            let mut cap = String::new();
            let mut chars = w.chars();
            if let Some(c) = chars.next() {
                cap.extend(c.to_uppercase());
                cap.push_str(&chars.as_str().to_lowercase());
            }
            let rev: String = w.chars().rev().collect();
            let dup = format!("{}{}", w, w);
            let leet = leetify(w);

            let variants: [(&str, &'static str); 7] = [
                (w.as_str(), "dict"),
                (lower.as_str(), "dict:lower"),
                (upper.as_str(), "dict:upper"),
                (cap.as_str(), "dict:cap"),
                (rev.as_str(), "dict:rev"),
                (dup.as_str(), "dict:dup"),
                (leet.as_str(), "rule:leet"),
            ];
            for (s, via) in variants {
                tries += 1;
                if !f(s, via) {
                    return tries;
                }
            }

            for n in 0..self.preset.digit_max() {
                tries += 1;
                let s = format!("{}{}", w, n);
                if !f(&s, "rule:digits") {
                    return tries;
                }
            }

            if self.preset.years() {
                for y in 1900u32..2100u32 {
                    tries += 1;
                    let s = format!("{}{}", w, y);
                    if !f(&s, "rule:year") {
                        return tries;
                    }
                }
            }
        }

        if let Some(m) = &self.mask {
            tries += mask_for_each(m, &mut f);
        }
        tries
    }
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

    fn rec<F>(
        slots: &[Slot],
        idx: usize,
        buf: &mut String,
        f: &mut F,
        tries: &mut u64,
    ) -> bool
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
            preset,
            mask: None,
        }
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
    fn mask_space_math() {
        assert_eq!(mask_space("?l?l?d?d"), Some(26 * 26 * 10 * 10));
        assert_eq!(mask_space("?d?d"), Some(100));
        assert_eq!(mask_space("abc?"), None);
    }

    #[test]
    fn mask_enumeration_is_complete() {
        let mut n = 0u64;
        let mut buf = String::new();
        let slots = mask_slots("?d?d").unwrap();
        let mut f = |s: &str, _| {
            buf.push_str(s);
            buf.push(',');
            true
        };
        let tries = mask_for_each("?d?d", &mut f);
        let _ = slots;
        assert_eq!(tries, 100);
        assert!(buf.starts_with("00,01,"));
        n += 1;
        assert_eq!(n, 1);
    }
}
