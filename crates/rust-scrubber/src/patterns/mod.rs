//! The 49 built-in patterns. 35 of them come from Laravel-Scrubber's
//! `RegexCollection`; the README lists where they differ from it.
//!
//! Patterns that need lookaround in PHP are rewritten without it, using a
//! capture group to select the redacted text and a [`Guard`] or a refinement
//! for the checks. All are compiled ASCII case-insensitive; a source that
//! starts with `(?-i)` matches a token with a case-sensitive prefix.

use std::sync::Arc;

use crate::pattern::{Guard, RegexPattern};

mod auth;
mod fields;
mod financial;
mod pii;
mod private_keys;
mod text;
mod tokens;

pub use auth::*;
pub(crate) use fields::ObjectEnds;
pub use fields::*;
pub use financial::*;
pub use pii::*;
pub use private_keys::*;
pub use tokens::*;

// Keep name lookup, the public list and the default order in sync.
macro_rules! builtins {
    ($(($name:literal, $build:ident)),+ $(,)?) => {
        /// Built-in pattern names: first those of Laravel-Scrubber, in its file
        /// order, then those that only this crate has.
        pub const NAMES: &[&str] = &[$($name),+];
        const BUILDERS: &[Builder] = &[$(($name, $build)),+];
    };
}

type Builder = (&'static str, fn() -> RegexPattern);

builtins! {
    ("AmericanExpressCreditCard", american_express_credit_card),
    ("AnthropicApiKey", anthropic_api_key),
    ("AuthorizationBasic", authorization_basic),
    ("AuthorizationBearer", authorization_bearer),
    ("AwsAccessKey", aws_access_key),
    ("DiscoverCreditCard", discover_credit_card),
    ("EmailAddress", email_address),
    ("FacebookAccessToken", facebook_access_token),
    ("Firebase", firebase),
    ("GithubAccessToken", github_access_token),
    ("GithubPersonalAccessToken", github_personal_access_token),
    ("GoogleApi", google_api),
    ("GoogleCaptcha", google_captcha),
    ("GoogleOauth", google_oauth),
    ("HerokuApiKey", heroku_api_key),
    ("Iban", iban),
    ("IpAddressV4", ip_address_v4),
    ("IpAddressV6", ip_address_v6),
    ("JsonWebToken", json_web_token),
    ("MailgunApiKey", mailgun_api_key),
    ("MasterCardCreditCard", master_card_credit_card),
    ("OpenAiApiKey", open_ai_api_key),
    ("PgpPrivateBlock", pgp_private_block),
    ("PhoneNumber", phone_number),
    ("RsaPrivateKey", rsa_private_key),
    ("SlackToken", slack_token),
    ("SocialSecurityNumber", social_security_number),
    ("SshDcPrivateKey", ssh_dc_private_key),
    ("SshDsaPrivateKey", ssh_dsa_private_key),
    ("StripeSecretKey", stripe_secret_key),
    ("TroyCreditCard", troy_credit_card),
    ("TwilioAccountSid", twilio_account_sid),
    ("TwilioApiKey", twilio_api_key),
    ("TwilioAppSid", twilio_app_sid),
    ("VisaCreditCard", visa_credit_card),
    // Rust-only (parity exceptions)
    ("OpensshPrivateKey", openssh_private_key),
    ("EncryptedPrivateKey", encrypted_private_key),
    ("DsaPrivateKey", dsa_private_key),
    ("AwsSecretAccessKey", aws_secret_access_key),
    ("DinersCreditCard", diners_credit_card),
    ("GitlabToken", gitlab_token),
    ("HuggingFaceToken", hugging_face_token),
    ("JcbCreditCard", jcb_credit_card),
    ("NpmToken", npm_token),
    ("PypiToken", pypi_token),
    ("SecretField", secret_field),
    ("UnionPayCreditCard", union_pay_credit_card),
    ("UrlCredentials", url_credentials),
    ("VaultToken", vault_token),
}

/// Every built-in pattern, in [`NAMES`] order.
pub fn all() -> Vec<RegexPattern> {
    BUILDERS.iter().map(|(_, build)| build()).collect()
}

/// The built-in pattern with this name.
pub(crate) fn by_name(name: &str) -> Option<RegexPattern> {
    BUILDERS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, build)| build())
}

/// Replaces PHP's `(?!000|666|9\d{2})`, `(?!00)` and `(?!0000)` lookaheads, and
/// rejects one separator without the other: `10001-1234` is a ZIP+4 code.
fn valid_ssn() -> Guard {
    Arc::new(|hay, caps| {
        let group = |i| caps.get(i).map_or(&b""[..], |m| m.as_bytes());
        let (area, mid, serial) = (group(1), group(2), group(3));
        let separators = caps.get(0).map_or(0, |m| m.len()) - 9;
        // The digits after the point of a decimal number.
        let at = caps.get(0).map_or(0, |m| m.start());
        let fraction = matches!(hay[..at], [.., b'0'..=b'9', b'.']);
        separators != 1
            && !fraction
            && area != b"000"
            && area != b"666"
            && area.first() != Some(&b'9')
            && mid != b"00"
            && serial != b"0000"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders_and_names_agree() {
        let keys: Vec<&str> = BUILDERS.iter().map(|(n, _)| *n).collect();
        assert_eq!(keys, NAMES);
        for &(name, build) in BUILDERS {
            assert_eq!(build().name(), name);
        }
    }
}
