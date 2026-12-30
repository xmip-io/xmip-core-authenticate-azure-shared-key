//! The inward side: a far end's signed request read into a claim for the
//! gates (`identity::authenticate::admit`), and the gate that checks the claim against
//! the account keys it holds.
//!
//! A far end hands the request in one step, as `net::http::signing` writes
//! it. This module computes the string to sign from the request itself and
//! claims the account its `Authorization` names, with that string and the
//! signature as its proof; the gate signs the string with the key it holds
//! for that account and compares in constant time.

use std::collections::BTreeMap;
use std::fmt;

use codec::base64;
use context::Verified;
use identity::authenticate::admit::{Claim, Claiming, Inward, Opening};
use identity::authenticate::{AuthenticateError, Authenticator};
use identity::identify::Presented;
use xcore::{Mechanism, Secret};

use crate::{SCHEME, key, mac, string_to_sign};

/// The proof the string to sign rides under, computed by the far end.
pub const TO_SIGN: &str = "azure-shared-key.to-sign";

/// The proof the client's signature rides under, in base64.
pub const SIGNATURE: &str = "azure-shared-key.signature";

/// Shared Key's inward side: a request read into an `azure-shared-key`
/// claim.
#[derive(Clone, Copy, Debug, Default)]
pub struct SharedKeyInward;

impl Inward for SharedKeyInward {
    fn names(&self) -> &'static [&'static str] {
        &[SCHEME]
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        (name == SCHEME).then(|| {
            Box::new(Reading {
                named: opening.user.map(str::to_string),
            }) as Box<dyn Claiming>
        })
    }
}

/// One request, and the account its protocol named before it, where it
/// named one.
struct Reading {
    named: Option<String>,
}

impl Claiming for Reading {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        let signing = net::http::signing::read(response)
            .map_err(|failure| AuthenticateError::new(failure.message))?;
        let request = &signing.request;
        let authorization = request
            .header_value(codec::header::AUTHORIZATION)
            .ok_or_else(|| AuthenticateError::new("a request with no Authorization"))?;
        let (account, signature) = authorization
            .strip_prefix(SCHEME)
            .and_then(|rest| rest.strip_prefix(' '))
            .and_then(|rest| rest.split_once(':'))
            .filter(|(account, signature)| !account.is_empty() && !signature.is_empty())
            .ok_or_else(|| {
                AuthenticateError::new(
                    "an Authorization that is not SharedKey <account>:<signature>",
                )
            })?;
        if let Some(named) = self.named.as_deref().filter(|named| *named != account) {
            return Err(AuthenticateError::new(format!(
                "the request is signed for '{account}' where its protocol named '{named}'"
            )));
        }
        let to_sign = string_to_sign(account, request, signing.length());
        Ok(Claim::Presented(
            Presented::passed(crate::mechanism(), account)
                .with_proof(TO_SIGN, to_sign)
                .with_proof(SIGNATURE, signature),
        ))
    }
}

/// The gate: an `azure-shared-key` claim checked against the account key
/// held for its account.
#[derive(Clone, Default)]
pub struct SharedKeyAuthenticator {
    keys: BTreeMap<String, Secret>,
    freshness: identity::authenticate::replay::Signed,
}

impl SharedKeyAuthenticator {
    /// Set the clock and permitted request skew before opening the gate.
    #[must_use]
    pub fn with_clock(mut self, clock: identity::authenticate::clock::Clock) -> Self {
        self.freshness = identity::authenticate::replay::Signed::new(clock);
        self
    }

    /// Holding no key yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, holding `secret`, base64 as the portal shows it, as the
    /// key of `account`.
    #[must_use]
    pub fn holding(mut self, account: impl Into<String>, secret: Secret) -> Self {
        self.keys.insert(account.into(), secret);
        self
    }
}

/// The accounts alone: a key is never printed.
impl fmt::Debug for SharedKeyAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedKeyAuthenticator")
            .field(&self.keys.keys())
            .finish()
    }
}

impl Authenticator for SharedKeyAuthenticator {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        let name = presented.mechanism.name();
        if name != self.mechanism().name() {
            return Err(AuthenticateError::new(format!(
                "'{name}' is not a claim the azure-shared-key verifier reads"
            )));
        }
        let proof = |which: &str| {
            presented.proof(which).ok_or_else(|| {
                AuthenticateError::new(format!(
                    "no '{which}' proof was presented with the account '{}'",
                    presented.value
                ))
            })
        };
        let (to_sign, signature) = (proof(TO_SIGN)?, proof(SIGNATURE)?);
        let Some(secret) = self.keys.get(&presented.value) else {
            return Ok(Verified::Refused);
        };
        // Which secret is said here, where the key's own refusal names none.
        let Ok(key) = key(secret.text()) else {
            return Err(AuthenticateError::new(format!(
                "the secret '{}' held for the account '{}' is no account key: one is base64",
                secret.name(),
                presented.value
            )));
        };
        let Ok(given) = base64::decode(signature) else {
            return Ok(Verified::Refused);
        };
        Ok(
            if mac(&key, to_sign).verify(&given)
                && signed_at(to_sign).is_some_and(|at| self.freshness.admit(&given, at))
            {
                Verified::Proven
            } else {
                Verified::Refused
            },
        )
    }
}

fn signed_at(text: &str) -> Option<i64> {
    let mut stamps = text
        .lines()
        .skip(12)
        .take_while(|line| line.starts_with("x-ms-"))
        .filter_map(|line| line.strip_prefix("x-ms-date:"));
    let stamp = stamps.next()?;
    if stamps.next().is_some() {
        return None;
    }
    net::http::date::read_rfc1123(stamp)
}
