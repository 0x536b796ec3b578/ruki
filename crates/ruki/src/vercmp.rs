//! Kernel release ordering: rpm's `rpmvercmp` rules applied to a whole kernel release
//! (`7.3.8-300.fc45.x86_64`), which is how `dnf` orders installed kernels.
//!
//! Segments are maximal runs of digits or of ASCII letters; every other byte separates them.
//! A numeric segment is newer than an alphabetic one; numeric segments compare as numbers
//! (leading zeros ignored), alphabetic ones bytewise; `~` sorts before everything (pre-release)
//! and `^` after the end of the other string (post-release). When one string runs out of
//! segments first, the other is newer.

use std::cmp::Ordering;

use rukibldr::KernelRelease;

/// Compares two kernel releases the way rpm compares version strings.
#[must_use]
pub fn cmp_kver(a: &KernelRelease, b: &KernelRelease) -> Ordering {
    rpmvercmp(a.as_str(), b.as_str())
}

/// `rpmvercmp(3)` on two strings.
#[must_use]
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    let skip = |s: &[u8]| -> usize {
        s.iter()
            .take_while(|c| !c.is_ascii_alphanumeric() && **c != b'~' && **c != b'^')
            .count()
    };
    loop {
        a = a.get(skip(a)..).unwrap_or_default();
        b = b.get(skip(b)..).unwrap_or_default();
        // Tilde: older than anything, even the end of the string.
        match (a.first() == Some(&b'~'), b.first() == Some(&b'~')) {
            (true, true) => {
                a = a.get(1..).unwrap_or_default();
                b = b.get(1..).unwrap_or_default();
                continue;
            }
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        // Caret: newer than the end of the string, older than any other segment.
        match (a.first() == Some(&b'^'), b.first() == Some(&b'^')) {
            (true, true) => {
                a = a.get(1..).unwrap_or_default();
                b = b.get(1..).unwrap_or_default();
                continue;
            }
            (true, false) => {
                return if b.is_empty() {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (false, true) => {
                return if a.is_empty() {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (false, false) => {}
        }
        if a.is_empty() || b.is_empty() {
            break;
        }
        let numeric = a.first().is_some_and(u8::is_ascii_digit);
        let seg = |s: &[u8]| -> usize {
            if numeric {
                s.iter().take_while(|c| c.is_ascii_digit()).count()
            } else {
                s.iter().take_while(|c| c.is_ascii_alphabetic()).count()
            }
        };
        let (la, lb) = (seg(a), seg(b));
        let (sa, sb) = (
            a.get(..la).unwrap_or_default(),
            b.get(..lb).unwrap_or_default(),
        );
        if sb.is_empty() {
            // Different kinds of segment: the numeric one is newer.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let order = if numeric {
            let trim = |s: &[u8]| -> usize { s.iter().take_while(|c| **c == b'0').count() };
            let na = sa.get(trim(sa)..).unwrap_or_default();
            let nb = sb.get(trim(sb)..).unwrap_or_default();
            na.len().cmp(&nb.len()).then_with(|| na.cmp(nb))
        } else {
            sa.cmp(sb)
        };
        if order != Ordering::Equal {
            return order;
        }
        a = a.get(la..).unwrap_or_default();
        b = b.get(lb..).unwrap_or_default();
    }
    match (a.is_empty(), b.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        (false, _) => Ordering::Greater,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn matches_rpm_for_kernel_releases_and_reference_cases() {
        let cases = [
            ("7.3.8-300.fc45.x86_64", "7.3.6-300.fc45.x86_64", Greater),
            ("7.3.10-300.fc45.x86_64", "7.3.9-300.fc45.x86_64", Greater),
            ("7.10.1-100.fc45.x86_64", "7.9.20-300.fc45.x86_64", Greater),
            ("7.3.6-301.fc45.x86_64", "7.3.6-300.fc45.x86_64", Greater),
            ("7.3.6-300.fc45.x86_64", "7.3.6-300.fc45.x86_64", Equal),
            ("7.3.6-300.fc46.x86_64", "7.3.6-300.fc45.x86_64", Greater),
            // rpm's own test vectors (rpmio/rpmvercmp tests).
            ("1.0", "1.0", Equal),
            ("1.0", "2.0", Less),
            ("2.0.1", "2.0", Greater),
            ("2.0.1a", "2.0.1", Greater),
            ("5.5p1", "5.5p2", Less),
            ("5.5p10", "5.5p1", Greater),
            ("10xyz", "10.1xyz", Less),
            ("xyz10", "xyz10.1", Less),
            ("1.0010", "1.9", Greater),
            ("1.05", "1.5", Equal),
            ("1.0", "1", Greater),
            ("2.0", "2_0", Equal),
            ("a", "1", Less),
            ("1.0~rc1", "1.0", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0^", "1.0", Greater),
            ("1.0^git1", "1.0.1", Less),
        ];
        for (a, b, want) in cases {
            assert_eq!(rpmvercmp(a, b), want, "{a} vs {b}");
            assert_eq!(rpmvercmp(b, a), want.reverse(), "{b} vs {a}");
        }
    }
}
