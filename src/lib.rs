#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Authenticate by Shared Key: what a request to Azure Storage carries to
//! prove who sent it, both sides.
//!
//! The string to sign Azure documents for version 2009-09-19 and later:
//! the verb, eleven standard headers in a fixed order, every `x-ms-` header
//! canonicalized, and the resource with its query parameters one per line.
//! The signature is HMAC-SHA256 under the account key, base64 both ways.
//! Both sides are here: a Party's account key presented on what a Location
//! sends ([`SharedKeyPresenter`]), and a far end's request read into a
//! claim ([`SharedKeyInward`]) that the gates check against the keys they
//! hold ([`SharedKeyAuthenticator`]), with the HMAC's own constant-time
//! check at the end.
//!
//! ```text
//! lib.rs      the string to sign and its HMAC: what both sides compute
//! present.rs  outward: a request signed (identity::authenticate::present)
//! admit.rs    inward: a far end's request, its claim for the gates
//!             (identity::authenticate::admit), and the gate that checks the claim
//! ```
//!
//! **What a transport keeps.** A request reaches the presenter, and a far
//! end's request this module, as one challenge (`net::http::signing`): an
//! empty scope line, then the head as it travels, which carries `x-ms-date`
//! and `x-ms-version`, the protocol's headers the technology writes. The
//! identity's value is the account and its secret the account key, as the
//! portal shows it: base64.
//!
//! The mechanism's computation in its own module (the owner, 2026-12-04:
//! *Each authentication should be in its module aka repo*), declared here
//! ([`mechanism`]). azure-blob carried it until 2026-09-22 and the azure
//! transport until 2026-12-04.
//!
//! **The body is not signed.** Shared Key covers `Content-Length` and, when
//! the sender chooses to send it, `Content-MD5`; the bytes themselves are
//! covered only through that digest. This is Azure's scheme, not a
//! shortcut here — S3's Signature Version 4 hashes the payload and this
//! does not — and it is why a request that reaches the service over
//! plaintext HTTP can have its content altered by anything in the path.
//! TLS is the answer to that, not a stronger signature. It is also why a
//! Message is signed before its first byte is read: the challenge carries
//! its length alone (open problem 38, 2026-12-02).

pub mod admit;
pub mod present;

pub use admit::{SharedKeyAuthenticator, SharedKeyInward};
pub use present::SharedKeyPresenter;

use std::fmt::NumBuffer;

use codec::base64;
use codec::digest::HmacSha256;
use identity::authenticate::AuthenticateError;
use net::http::Request;
use xcore::{Assurance, IdentityClass, Layer, Mechanism};
use zeroize::Zeroizing;

/// The scheme an `Authorization` signed by Shared Key opens with.
pub const SCHEME: &str = "SharedKey";

/// The standard headers in the order the string to sign lists them.
const STANDARD_HEADERS: [&str; 11] = [
    "content-encoding",
    "content-language",
    "content-length",
    "content-md5",
    "content-type",
    "date",
    "if-modified-since",
    "if-match",
    "if-none-match",
    "if-unmodified-since",
    "range",
];

/// The mechanism, declared by this module, which implements it: an account
/// key both sides hold, proved by whoever sends the request.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "azure-shared-key",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// The account key `key`, as the portal shows it, decoded, and overwritten
/// as it is dropped.
///
/// # Errors
///
/// Where it is not base64, said without the key.
pub fn key(key: &str) -> Result<Zeroizing<Vec<u8>>, AuthenticateError> {
    // The decoder's refusal quotes the text it refused, here a secret.
    let Ok(decoded) = base64::decode(key.trim()) else {
        return Err(AuthenticateError::new("an account key that is not base64"));
    };
    Ok(Zeroizing::new(decoded))
}

/// The HMAC under the account key `key` over `to_sign`: finished it is the
/// signature, and its check compares one in constant time.
#[must_use]
pub fn mac(key: &[u8], to_sign: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new(key);
    mac.update(to_sign.as_bytes());
    mac
}

/// The string to sign: the verb, the standard headers, the canonicalized
/// `x-ms-` headers and the canonicalized resource, newline-separated.
///
/// `Content-Length` is the body's length, `length`, and empty where the
/// body is empty, as versions from 2015-02-21 have it.
#[must_use]
pub fn string_to_sign(account: &str, request: &Request, length: u64) -> String {
    let mut out = String::with_capacity(256);
    out.push_str(&request.method);
    for name in STANDARD_HEADERS {
        out.push('\n');
        if name != "content-length" {
            out.push_str(request.header_value(name).unwrap_or_default());
        } else if length != 0 {
            out.push_str(length.format_into(&mut NumBuffer::new()));
        }
    }
    let mut canonical: Vec<(String, &str)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
        .filter(|(name, _)| name.starts_with("x-ms-"))
        .collect();
    canonical.sort();
    let mut query: Vec<(String, &str)> = request
        .query
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str()))
        .collect();
    query.sort();
    for (name, value) in canonical {
        push_line(&mut out, &name, value);
    }
    out.push_str("\n/");
    out.push_str(account);
    out.push_str(&request.path);
    for (name, value) in query {
        push_line(&mut out, &name, value);
    }
    out
}

/// One `name:value` line onto `out`, after the line before it.
fn push_line(out: &mut String, name: &str, value: &str) {
    out.push('\n');
    out.push_str(name);
    out.push(':');
    out.push_str(value);
}

#[cfg(test)]
mod tests;
