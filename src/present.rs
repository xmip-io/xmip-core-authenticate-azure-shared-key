//! The outward side: a request a Location sends signed with the account key
//! a Party holds (ADR-0019 clause 3, amendment 2026-12-04), in this module,
//! which checks a signature inward.
//!
//! The identity's value is the account and its secret the account key, as
//! the portal shows it. The challenge is the request as `net::http::signing`
//! writes it, its scope line empty; what is said is the `Authorization`
//! value, `SharedKey <account>:<signature>`. A request is signed whatever
//! protects the channel: the key never travels.

use codec::base64;
use identity::authenticate::AuthenticateError;
use identity::authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step,
};
use xcore::{Mechanism, SecretKind};
use zeroize::Zeroizing;

use crate::{SCHEME, key, mac, string_to_sign};

/// HTTP's `Authorization: SharedKey`.
pub const AUTHORIZATION: Form = Form::new(Frame::Authorization, SCHEME);

/// A Party's `azure-shared-key` identity, its value the account and its
/// secret the account key, signing each request it is handed.
#[derive(Clone, Copy, Debug, Default)]
pub struct SharedKeyPresenter;

impl Presenter for SharedKeyPresenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        &[AUTHORIZATION]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != AUTHORIZATION {
            return Err(identity::authenticate::present::unpresented(
                &self.mechanism(),
                form,
            ));
        }
        // Which secret is said here, where the key's own refusal names none.
        let Ok(key) = key(identity.held(SecretKind::Password, "azure-shared-key")?) else {
            return Err(AuthenticateError::new(format!(
                "the secret '{}' is no account key: one is base64, as the portal shows it",
                identity.secret.name()
            )));
        };
        if identity.value.is_empty() {
            return Err(AuthenticateError::new(format!(
                "Shared Key names the account a request is signed for, and the secret '{}' is \
                 presented for none",
                identity.secret.name()
            )));
        }
        Ok(Box::new(Signing {
            account: identity.value.to_string(),
            key: Some(key),
        }))
    }
}

/// One request's signature, its key dropped once it is made.
struct Signing {
    account: String,
    key: Option<Zeroizing<Vec<u8>>>,
}

impl Exchange for Signing {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        let Some(key) = self.key.take() else {
            return Ok(Step::Done);
        };
        let signing = net::http::signing::read(challenge)
            .map_err(|failure| AuthenticateError::new(failure.message))?;
        let to_sign = string_to_sign(&self.account, &signing.request, signing.length());
        let signature = base64::encode(&mac(&key, &to_sign).finish());
        Ok(Step::Send(Said::from(format!(
            "{SCHEME} {}:{signature}",
            self.account
        ))))
    }
}
