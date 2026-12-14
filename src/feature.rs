//! 候选级特征打分：给每个候选一个整数分，只影响顺序，不改变候选集合。
//!
//! 这些特征都是「人怎么选口令」的粗假设，没有训练、没有拟合参数，所以每条都能单独
//! 说清为什么加分。分数只用于排序，绝对大小没有意义，只有相对次序有意义。

/// 常见数字尾巴：顺序即常见度，越靠前加分越多。
const TAIL_DIGITS: [&str; 12] = [
    "1", "123", "0", "12", "1234", "00", "7", "666", "888", "007", "321", "000",
];

/// 常见年份区间：泄露库里 19xx/20xx 的年份尾巴占比最高。
fn is_year_tail(s: &str) -> bool {
    let n: u32 = match s.parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    (1950..=2029).contains(&n)
}

/// 末尾连续数字的长度与内容（没有尾巴时返回空串）。
fn tail_digits(s: &str) -> &str {
    let b = s.as_bytes();
    let mut i = b.len();
    while i > 0 && b[i - 1].is_ascii_digit() {
        i -= 1;
    }
    &s[i..]
}

/// 最长连续重复字符长度（"aaa" = 3）。
fn max_run(s: &str) -> usize {
    let mut best = 0;
    let mut cur = 0;
    let mut prev = None;
    for c in s.chars() {
        if Some(c) == prev {
            cur += 1;
        } else {
            cur = 1;
            prev = Some(c);
        }
        best = best.max(cur);
    }
    best
}

fn has_leet(s: &str) -> bool {
    s.contains('@') || s.contains('0') || s.contains('1') || s.contains('$')
}

/// 候选打分。返回值只有相对意义：越大越该先试。
pub(crate) fn score(s: &str) -> i64 {
    let mut sc = 0i64;
    let len = s.chars().count() as i64;
    let tail = tail_digits(s);
    let tail_len = tail.len() as i64;

    // 长度：8–12 位是泄露库的众数区间，过短过长都降权。
    sc += match len {
        6..=12 => 10,
        13..=16 => 2,
        _ => -6,
    };

    if !tail.is_empty() {
        if is_year_tail(tail) {
            sc += 40;
        }
        if let Some(pos) = TAIL_DIGITS.iter().position(|t| *t == tail) {
            // 越靠前的尾巴越常见：12 条表最多加 24 分
            sc += 24 - (pos as i64) * 2;
        }
        sc += match tail_len {
            1 | 2 => 8,
            4 => {
                if is_year_tail(tail) {
                    4
                } else {
                    -2
                }
            }
            _ => 0,
        };
        // 四位以上又不是年份，多半不是人挑的
        if tail_len >= 5 {
            sc -= 12;
        }
    }

    // 大小写形态：首字母大写 + 其余小写是最常见的书写习惯；全大写少见。
    let mut chars = s.chars();
    if let Some(first) = chars.next() {
        if first.is_uppercase() && chars.clone().all(|c| !c.is_uppercase()) {
            sc += 14;
        } else if s.chars().all(|c| !c.is_uppercase()) {
            sc += 6;
        } else if s.chars().all(|c| !c.is_lowercase()) {
            sc -= 18;
        }
    }

    if has_leet(s) {
        sc += 8;
    }
    if max_run(s) >= 3 {
        sc -= 10;
    }
    // 尾部符号（只有 wide 才会生成）比尾部数字少见
    if s.ends_with(|c: char| c.is_ascii_punctuation()) {
        sc += 4;
    }
    sc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn year_tail_beats_random_four_digits() {
        assert!(score("tiger1987") > score("tiger7341"));
        assert!(score("maple2024") > score("maple9382"));
    }

    #[test]
    fn common_tails_come_first() {
        assert!(score("tiger123") > score("tiger120"));
        assert!(score("tiger2024") > score("tiger1234"));
    }

    #[test]
    fn shape_and_noise() {
        assert!(score("Tiger1987") > score("TIGER1987"));
        assert!(score("tiger1987") > score("tigerrr1987"));
        assert!(score("tiger198712") < score("tiger1987"));
    }

    #[test]
    fn tail_and_run_helpers() {
        assert_eq!(tail_digits("abc123"), "123");
        assert_eq!(tail_digits("abc"), "");
        assert_eq!(max_run("aabbbc"), 3);
        assert_eq!(max_run("abc"), 1);
    }
}
