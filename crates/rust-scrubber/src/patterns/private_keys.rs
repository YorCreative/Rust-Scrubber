//! PEM and PGP private key blocks.
//!
//! The redact group runs greedily to the last END line, so each search resumes
//! after it: one value with several keys is one match, as in PHP, and later
//! BEGIN lines inside the group are not searched again.

use crate::pattern::RegexPattern;

/// Redact the contents of RSA private key blocks.
pub fn rsa_private_key() -> RegexPattern {
    RegexPattern::key_block(
        "RsaPrivateKey",
        "-----BEGIN RSA PRIVATE KEY-----",
        "END RSA PRIVATE KEY",
    )
    .testable(
        r#"-----BEGIN RSA PRIVATE KEY-----
MIICWgIBAAKBgHvacpChvJ0Z/3rmMvH8+qxXOsPGXfi7WEz3LyhJq7G50fMyEi58
C1XFLeSVyAxtpe7M68xICbUV6uGB2YQNkjSMHSdWn+TAbypMH1/KkGTf1ZGZ15Bb
lYQmnV7ihIVba8PgjP/S9pt399fXGFCQtl2rTxWiZOku8VctV2CnWzV7AgMBAAEC
gYBFLzyqAD79PyWQgIDa3mck2EFSVT/vDq//pmCoT6biS5u1DzZK0y39xnyhYO3z
y1hSshPR9De/+TNQrxlTg8U0XVIwULO1m0MDNPDktZWFJ1ryaLaWO95k8hqQ68Gv
0ZToeq9FCXcACUDzHhPyuRZ4fZdikltvj+KxgmjVJ5PJYQJBANPbS0KJegHBXOVd
oohaEJ2ancAulUf6kx03WXwl/MUzOdvPB8KJCP8DVUOgTUkmSQ5B+piy1pUiNkr1
cP9EnisCQQCVqPF9wX56kIby+BNvTOA08Xd4rT8rYF0w7OJmCU7dwJV9Vb425viP
DzvoDa5zDojY/pZfOYRfJs027F52Pm3xAkBc2cjDUaNyb3+6Wu5oGikcGe63kvME
R/MAJAkJG1EMUKY0CymYfhy+P4S4DeKxg6ETKaGeGQto80SeV7H9fuJfAkBJ0vSM
3A3P18s5vzWXCYzvkM0mMg+fDgHqSG/FdYH50S3sjYcu/fBOYW1jopwTFXBb2fnD
L1Qku7cvCJnwKguBAkA9oUUEMC2CaFrKskFRWQPjkzy82oOWdYP8pwDsHLy+33tk
6EgPsdWHTOuCih7cpgpn4EvtJPbV5k1OzNv5WAs7
-----END RSA PRIVATE KEY-----"#,
    )
}

/// Redact the contents of OpenPGP private key armor.
pub fn pgp_private_block() -> RegexPattern {
    RegexPattern::key_block(
        "PgpPrivateBlock",
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "END PGP PRIVATE KEY BLOCK",
    )
    .testable(
        r#"-----BEGIN PGP PRIVATE KEY BLOCK-----
Comment: Alice's OpenPGP Transferable Secret Key
Comment: https://www.ietf.org/id/draft-bre-openpgp-samples-01.html

lFgEXEcE6RYJKwYBBAHaRw8BAQdArjWwk3FAqyiFbFBKT4TzXcVBqPTB3gmzlC/U
b7O1u10AAP9XBeW6lzGOLx7zHH9AsUDUTb2pggYGMzd0P3ulJ2AfvQ4RtCZBbGlj
ZSBMb3ZlbGFjZSA8YWxpY2VAb3BlbnBncC5leGFtcGxlPoiQBBMWCAA4AhsDBQsJ
CAcCBhUKCQgLAgQWAgMBAh4BAheAFiEE64W7X6M6deFelE5j8jFVDE9H444FAl2l
nzoACgkQ8jFVDE9H447pKwD6A5xwUqIDprBzrHfahrImaYEZzncqb25vkLV2arYf
a78A/R3AwtLQvjxwLDuzk4dUtUwvUYibL2sAHwj2kGaHnfICnF0EXEcE6RIKKwYB
BAGXVQEFAQEHQEL/BiGtq0k84Km1wqQw2DIikVYrQrMttN8d7BPfnr4iAwEIBwAA
/3/xFPG6U17rhTuq+07gmEvaFYKfxRB6sgAYiW6TMTpQEK6IeAQYFggAIBYhBOuF
u1+jOnXhXpROY/IxVQxPR+OOBQJcRwTpAhsMAAoJEPIxVQxPR+OOWdABAMUdSzpM
hzGs1O0RkWNQWbUzQ8nUOeD9wNbjE3zR+yfRAQDbYqvtWQKN4AQLTxVJN5X5AWyb
Pnn+We1aTBhaGa86AQ==
=n8OM
-----END PGP PRIVATE KEY BLOCK-----"#,
    )
}

/// Redact EC private key blocks under the legacy `SshDcPrivateKey` name.
pub fn ssh_dc_private_key() -> RegexPattern {
    RegexPattern::key_block(
        "SshDcPrivateKey",
        "-----BEGIN EC PRIVATE KEY-----",
        "END EC PRIVATE KEY",
    )
    .testable(
        r#"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIKEubpBiHkZQYlORbCy8gGTz8tzrWsjBJA6GfFCrQ98coAoGCCqGSM49
AwEHoUQDQgAEOr6rMmRRNKuZuwws/hWwFTM6ECEEaJGGARCJUO4UfoURl8b4JThG
t8VDFKeR2i+ZxE+xh/wTBaJ/zvtSqZiNnQ==
-----END EC PRIVATE KEY-----"#,
    )
}

/// Matches PKCS#8 `BEGIN PRIVATE KEY` (PHP name).
pub fn ssh_dsa_private_key() -> RegexPattern {
    RegexPattern::key_block(
        "SshDsaPrivateKey",
        "-----BEGIN PRIVATE KEY-----",
        "END PRIVATE KEY",
    )
    .testable(
        r#"-----BEGIN PRIVATE KEY-----
MIIBTAIBADCCASwGByqGSM44BAEwggEfAoGBAJ4vZpJ9H6iJR/UU1gJbHTR6in8o
a4vX1Vdvj/V53Q1U2lS0VdkAZyZQiWfO9QTO5oM0Y4S7DtTX3UIiuSuKVWMD55pi
WuTgDemf4ZsVAdxcQ6RKCYSwiO0o3O+7RwX2aEzb/KaMqphoHtwRPWhxp5Mbz9kz
DD9T+xQAzsfsuhGVAhUA1kA8zoR9/NuIDs07OdP76UX3UnkCgYEAmB2kVCBqooud
n/zU0dFeXY8RD2OoobKbvdnFeyl8qG3BskLp+1qzHEVT9zI8+6DmJnSxcxyjuT+/
ZO1JnUSX9GNPfWwA4khntera6cLe8qm3fJiWRdsen5XZFFYqvj8A6e5x6qdVCehL
Gc1ZLn0ewTtLDYYpTM/QqFYI7XxKDaEEFwIVAJI+/0a+OZzLkhusqYQatAuGgAvH
-----END PRIVATE KEY-----"#,
    )
}

// Rust-only (parity exception): no PHP counterpart.

/// Redact the contents of OpenSSH private key blocks.
pub fn openssh_private_key() -> RegexPattern {
    RegexPattern::key_block(
        "OpensshPrivateKey",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "END OPENSSH PRIVATE KEY",
    )
    .testable(
        r#"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2KdwAAAJgXy1mZF8tZ
mQAAAAtzc2gtZWQyNTUxOQAAACDx7Zqv0kFzQxM5W8tq3mN2R4pL0eT9cYvB6sH1aJ2Kdw
-----END OPENSSH PRIVATE KEY-----"#,
    )
}

/// Redact encrypted PKCS#8 private key blocks.
pub fn encrypted_private_key() -> RegexPattern {
    RegexPattern::key_block(
        "EncryptedPrivateKey",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "END ENCRYPTED PRIVATE KEY",
    )
    .testable(
        r#"-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQIfakeSaltAAAAAgIIAAAw
DAYIKoZIhvcNAgkFADAUBggqhkiG9w0DBwQIfakeIvAAAAAABIIEyFAKEBODYFAKEBOD
Y0ZBS0VCT0RZRkFLRUJPRFlGQUtFQk9EWUZBS0VCT0RZRkFLRUJPRFlGQUtFQk9EWQ==
-----END ENCRYPTED PRIVATE KEY-----"#,
    )
}

/// Redact DSA private key blocks.
pub fn dsa_private_key() -> RegexPattern {
    RegexPattern::key_block(
        "DsaPrivateKey",
        "-----BEGIN DSA PRIVATE KEY-----",
        "END DSA PRIVATE KEY",
    )
    .testable(
        r#"-----BEGIN DSA PRIVATE KEY-----
MIIBugIBAAKBgQDfakeDSAkeyBodyFAKEfakeDSAkeyBodyFAKEfakeDSAkeyBodyFAKE
ZmFrZWRzYWtleWJvZHlmYWtlZHNha2V5Ym9keWZha2Vkc2FrZXlib2R5ZmFrZWRzYWtl
eWJvZHlmYWtlZHNha2V5Ym9keQIVAJfakeFAKEfakeFAKEfakeFAKEfakeFA
-----END DSA PRIVATE KEY-----"#,
    )
}
