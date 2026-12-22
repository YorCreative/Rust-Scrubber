//! Payment cards and bank accounts.

use std::ops::Range;

use super::text::{
    BEFORE_TOKEN, DIGIT_SEPARATOR, characters, follows_escape, has_digits, in_long_hex_run,
};
use crate::pattern::{Refined, RegexPattern};

/// A card pattern. `S` in a shape stands for the gap between two groups.
/// `LENGTHS` has bit n set when a number of n digits is possible.
fn card<const LENGTHS: u32>(name: &'static str, shapes: &[&str]) -> RegexPattern {
    let gap = format!("{DIGIT_SEPARATOR}{{0,3}}");
    RegexPattern::new(name, shapes.join("|").replace('S', &gap))
        .requires(has_digits::<2>)
        .refine(|hay, _, range| match card_number(hay, range, LENGTHS) {
            Some(number) => Refined::Redact(number),
            None => Refined::Retry,
        })
}

const fn lengths(min: u32, max: u32) -> u32 {
    ((1 << (max - min + 1)) - 1) << min
}

/// The longest number of a possible length that starts the candidate, stands
/// alone and passes the Luhn check.
fn card_number(hay: &[u8], range: Range<usize>, lengths: u32) -> Option<Range<usize>> {
    let digit_at = |at: Option<usize>| at.and_then(|i| hay.get(i)).is_some_and(u8::is_ascii_digit);
    let (start, before) = (range.start, range.start.checked_sub(1));
    if hay[..start].last().is_some_and(u8::is_ascii_digit) && !follows_escape(hay, start) {
        return None;
    }
    let digits = characters(hay, range);
    (12..=digits.len()).rev().find_map(|n| {
        let number = start..digits[n - 1] + 1;
        if lengths & 1 << n == 0 || digit_at(Some(number.end)) || !passes_luhn(hay, &digits[..n]) {
            return None;
        }
        // Sixteen digits in a row also occur in checksums and in fractions.
        let compact = number.len() == n;
        let fraction = before.is_some_and(|i| hay[i] == b'.' && digit_at(i.checked_sub(1)));
        (!compact || !fraction && !in_long_hex_run(hay, &number)).then_some(number)
    })
}

fn passes_luhn(hay: &[u8], digits: &[usize]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &at)| match (i % 2, u32::from(hay[at] - b'0')) {
            (0, d) => d,
            (_, d) if d > 4 => d * 2 - 9,
            (_, d) => d * 2,
        })
        .sum();
    sum % 10 == 0
}

/// Match American Express numbers, including the 4-6-5 grouping.
pub fn american_express_credit_card() -> RegexPattern {
    card::<{ lengths(15, 15) }>(
        "AmericanExpressCreditCard",
        &[r"3[47]\d{2}S\d{6}S\d{5}", r"3[47]\d{2}S\d{4}S\d{4}S\d{3}"],
    )
    .testable(r#"378282246310005"#)
}

/// Match Discover numbers with a 6011, 644–649 or 65 prefix.
pub fn discover_credit_card() -> RegexPattern {
    card::<{ lengths(16, 16) | lengths(19, 19) }>(
        "DiscoverCreditCard",
        &[r"(?:6011|64[4-9]\d|65\d{2})(?:S\d{4}){3}(?:S\d{3})?"],
    )
    .testable(r#"6011111111111117"#)
}

/// Match Mastercard numbers with a 51–55 or 2221–2720 prefix.
pub fn master_card_credit_card() -> RegexPattern {
    card::<{ lengths(16, 16) }>(
        "MasterCardCreditCard",
        &[r"(?:5[1-5]\d{2}|222[1-9]|22[3-9]\d|2[3-6]\d{2}|27[01]\d|2720)(?:S\d{4}){3}"],
    )
    .testable(r#"5555555555554444"#)
}

/// Match sixteen-digit Troy card numbers starting with 9792.
pub fn troy_credit_card() -> RegexPattern {
    card::<{ lengths(16, 16) }>("TroyCreditCard", &[r"9792(?:S\d{4}){3}"])
        .testable("9792000000001233")
}

/// Match Visa numbers of 16 or 19 digits, including grouped digits.
pub fn visa_credit_card() -> RegexPattern {
    card::<{ lengths(16, 16) | lengths(19, 19) }>(
        "VisaCreditCard",
        &[r"4\d{3}(?:S\d{4}){3}(?:S\d{3})?"],
    )
    .testable(r#"4242424242424242"#)
}

/// Match JCB numbers with a 3528–3589 prefix.
pub fn jcb_credit_card() -> RegexPattern {
    card::<{ lengths(16, 16) | lengths(19, 19) }>(
        "JcbCreditCard",
        &[r"35(?:2[89]|[3-8]\d)(?:S\d{4}){3}(?:S\d{3})?"],
    )
    .testable("3528000000001237")
}

/// Match UnionPay numbers of 16 to 19 digits with a 62 or 81 prefix.
pub fn union_pay_credit_card() -> RegexPattern {
    card::<{ lengths(16, 19) }>(
        "UnionPayCreditCard",
        &[
            r"(?:62|81)\d{2}(?:S\d{4}){3}(?:S\d{1,3})?",
            r"62\d{4}S\d{13}",
        ],
    )
    .testable("6200000000001235")
}

/// Match Diners Club numbers of 14 or 16 digits with a 300–305, 3095, 36, 38
/// or 39 prefix.
pub fn diners_credit_card() -> RegexPattern {
    card::<{ lengths(14, 14) | lengths(16, 16) }>(
        "DinersCreditCard",
        &[r"3(?:0[0-5]\d|095|[689]\d{2})S(?:\d{6}S\d{4}|\d{4}S\d{4}S\d{2}(?:\d{2})?)"],
    )
    .testable("30000000001234")
}

/// Country codes and IBAN lengths, from the SWIFT IBAN registry.
const IBAN_LENGTHS: &[(&[u8; 2], usize)] = &[
    (b"AD", 24),
    (b"AE", 23),
    (b"AL", 28),
    (b"AT", 20),
    (b"AZ", 28),
    (b"BA", 20),
    (b"BE", 16),
    (b"BG", 22),
    (b"BH", 22),
    (b"BI", 27),
    (b"BR", 29),
    (b"BY", 28),
    (b"CH", 21),
    (b"CR", 22),
    (b"CY", 28),
    (b"CZ", 24),
    (b"DE", 22),
    (b"DJ", 27),
    (b"DK", 18),
    (b"DO", 28),
    (b"EE", 20),
    (b"EG", 29),
    (b"ES", 24),
    (b"FI", 18),
    (b"FK", 18),
    (b"FO", 18),
    (b"FR", 27),
    (b"GB", 22),
    (b"GE", 22),
    (b"GI", 23),
    (b"GL", 18),
    (b"GR", 27),
    (b"GT", 28),
    (b"HN", 28),
    (b"HR", 21),
    (b"HU", 28),
    (b"IE", 22),
    (b"IL", 23),
    (b"IQ", 23),
    (b"IS", 26),
    (b"IT", 27),
    (b"JO", 30),
    (b"KW", 30),
    (b"KZ", 20),
    (b"LB", 28),
    (b"LC", 32),
    (b"LI", 21),
    (b"LT", 20),
    (b"LU", 20),
    (b"LV", 21),
    (b"LY", 25),
    (b"MC", 27),
    (b"MD", 24),
    (b"ME", 22),
    (b"MK", 19),
    (b"MN", 20),
    (b"MR", 27),
    (b"MT", 31),
    (b"MU", 30),
    (b"NI", 28),
    (b"NL", 18),
    (b"NO", 15),
    (b"OM", 23),
    (b"PK", 24),
    (b"PL", 28),
    (b"PS", 29),
    (b"PT", 25),
    (b"QA", 29),
    (b"RO", 24),
    (b"RS", 22),
    (b"RU", 33),
    (b"SA", 24),
    (b"SC", 31),
    (b"SD", 18),
    (b"SE", 24),
    (b"SI", 19),
    (b"SK", 24),
    (b"SM", 27),
    (b"SO", 23),
    (b"ST", 25),
    (b"SV", 28),
    (b"TL", 23),
    (b"TN", 24),
    (b"TR", 26),
    (b"UA", 29),
    (b"VA", 22),
    (b"VG", 24),
    (b"XK", 20),
    (b"YE", 30),
];

/// Mask IBANs, compact or in groups, whose length fits the country and whose
/// checksum (mod 97) is right.
pub fn iban() -> RegexPattern {
    RegexPattern::new(
        "Iban",
        format!(r"{BEFORE_TOKEN}([A-Z]{{2}}\d{{2}}(?:{DIGIT_SEPARATOR}?[A-Z0-9]){{11,30}})"),
    )
    .redact_group(1)
    .requires(has_digits::<2>)
    .refine(|hay, _, range| match iban_number(hay, range) {
        Some(number) => Refined::Redact(number),
        None => Refined::Retry,
    })
    .testable("GB21TEST00000012345678")
    .replacement("********************")
}

/// The candidate cut to the length of its country, if the checksum is right.
fn iban_number(hay: &[u8], range: Range<usize>) -> Option<Range<usize>> {
    let country = hay[range.start..range.start + 2].to_ascii_uppercase();
    let (_, length) = IBAN_LENGTHS.iter().find(|(c, _)| c[..] == country)?;
    let mut characters = characters(hay, range.clone());
    characters.truncate(*length);
    let end = characters.last()? + 1;
    if characters.len() < *length || hay.get(end).is_some_and(u8::is_ascii_alphanumeric) {
        return None;
    }
    // The first four characters move to the end, and A is 10 through Z 35.
    let (head, tail) = characters.split_at(4);
    let remainder =
        tail.iter()
            .chain(head)
            .fold(0u32, |sum, &i| match hay[i].to_ascii_uppercase() {
                letter @ b'A'..=b'Z' => (sum * 100 + u32::from(letter - b'A') + 10) % 97,
                digit => (sum * 10 + u32::from(digit - b'0')) % 97,
            });
    (remainder == 1).then_some(range.start..end)
}
