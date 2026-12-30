use std::assert_matches;
use std::sync::Arc;

use super::*;
use identity::authenticate::admit::{Admit, Answer, Gated, Inward, Opening, Proving};
use identity::authenticate::present::{Channel, Identity, Presenter, Step};
use net::http::signing::challenge;
use present::AUTHORIZATION;
use xcore::{Secret, SecretKind, SecretName};

const KEY: &str = "c2VjcmV0";
const AT: &str = "Tue, 08 Sep 2026 12:00:00 GMT";
/// The service version a test request names, as a transport writes it.
const VERSION: &str = "2021-08-06";

fn secret(value: &str) -> Secret {
    let name = SecretName::new("party-x.azure").expect("the secret's name should be valid");
    Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
        .expect("the key should make a secret")
}

/// `request`'s head as the presenter signs it for `acct` with `key`, its
/// body `length` bytes.
fn signed(request: Request, length: u64, key: &str) -> Request {
    let held = secret(key);
    let request = request
        .header("x-ms-date", AT)
        .header("x-ms-version", VERSION);
    let mut exchange = SharedKeyPresenter
        .present(
            Identity::new("acct", &held),
            AUTHORIZATION,
            &Channel::clear(),
        )
        .expect("the account key should be presented");
    let challenge =
        challenge("", &request, length).expect("the request should be written as a challenge");
    let Step::Send(said) = exchange
        .step(&challenge)
        .expect("the request should be signed")
    else {
        panic!("a signature");
    };
    assert_matches!(exchange.step(&[]), Ok(Step::Done), "said once");
    request.header(
        codec::header::AUTHORIZATION,
        said.text().expect("the Authorization value should be text"),
    )
}

/// Whether a far end holding `acct`'s key [`KEY`] admits `request`, its
/// body `length` bytes.
fn admits(request: &Request, length: u64) -> bool {
    let gate = Proving(vec![Arc::new(
        SharedKeyAuthenticator::new()
            .with_clock(identity::authenticate::clock::Clock::system(900).reading(|| 1_788_868_800))
            .holding("acct", secret(KEY)),
    )]);
    let inward: Vec<Arc<dyn Inward>> = vec![Arc::new(SharedKeyInward)];
    let admit = Gated::new(inward, Arc::new(gate));
    let challenge =
        challenge("", request, length).expect("the request should be written as a challenge");
    let answer = admit
        .exchange(SCHEME, &Opening::on(Channel::clear()))
        .expect("Shared Key should be offered")
        .step(&challenge);
    matches!(answer, Answer::Admitted { user, .. } if user == "acct")
}

#[test]
fn the_mechanism_is_declared_here_as_a_shared_secret_that_authenticates() {
    let declared = mechanism();
    assert_eq!(declared.name(), "azure-shared-key");
    assert_eq!(declared.module(), "xmip-core-identity-azure-shared-key");
    assert_eq!(declared.class(), IdentityClass::SharedSecret);
    assert_eq!(declared.layer(), Layer::Transport);
    assert!(declared.authenticates());
}

#[test]
fn the_string_to_sign_is_laid_out_as_azure_documents_it() {
    let request = Request::new("GET", "/orders")
        .query("restype", "container")
        .query("comp", "list")
        .query("prefix", "in/")
        .header(codec::header::HOST, "blob.local")
        .header("x-ms-version", VERSION)
        .header("x-ms-date", AT);
    assert_eq!(
        string_to_sign("acct", &request, 0),
        format!(
            "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:{AT}\nx-ms-version:{VERSION}\n\
             /acct/orders\ncomp:list\nprefix:in/\nrestype:container"
        )
    );
    let put = Request::new("PUT", "/orders/in%2F1.edi")
        .header(codec::header::CONTENT_TYPE, codec::mime::OCTET_STREAM)
        .header("x-ms-blob-type", "BlockBlob")
        .body(b"UNA");
    let to_sign = string_to_sign("acct", &put, 3);
    let lines: Vec<&str> = to_sign.split('\n').collect();
    let line = |at: usize| lines.get(at).copied();
    assert_eq!(line(3), Some("3"), "content-length is the body's length");
    assert_eq!(line(5), Some(codec::mime::OCTET_STREAM));
    assert_eq!(line(12), Some("x-ms-blob-type:BlockBlob"));
    assert_eq!(line(13), Some("/acct/orders/in%2F1.edi"));
}

#[test]
fn a_far_end_admits_a_signed_request_and_refuses_one_tampered_or_signed_with_another_key() {
    let put = Request::new("PUT", "/orders/in/1.edi")
        .header(codec::header::HOST, "blob.local")
        .body(b"UNA");
    let sent = signed(put, 3, KEY);
    assert!(
        sent.header_value(codec::header::AUTHORIZATION)
            .expect("the request should be signed")
            .starts_with("SharedKey acct:")
    );
    assert!(admits(&sent, 3));
    let mut tampered = sent.clone();
    tampered.body = b"UNB".to_vec();
    assert!(
        admits(&tampered, 3),
        "Shared Key signs Content-Length, not the bytes: a same-length body still \
         verifies, which is the scheme, not a defect here"
    );
    tampered.body = b"UNA and more".to_vec();
    assert!(!admits(&tampered, 12), "the length is signed");
    let mut tampered = sent;
    tampered.path = "/orders/in/2.edi".to_string();
    assert!(!admits(&tampered, 3));
    let other = signed(
        Request::new("PUT", "/orders/in/1.edi").body(b"UNA"),
        3,
        "d3Jvbmc=",
    );
    assert!(!admits(&other, 3));
    assert!(!admits(&Request::new("GET", "/"), 0));
    let bare = Request::new("GET", "/").header(codec::header::AUTHORIZATION, "SharedKey acct");
    assert!(!admits(&bare, 0));
}

#[test]
fn a_head_signed_for_a_body_sent_as_it_is_read_is_admitted_by_its_length() {
    // Open problem 38, 2026-12-02: Shared Key signs the length, never the
    // bytes, so a Message is signed before its first byte is read.
    let head = Request::new("PUT", "/orders/in/1.edi").header(codec::header::HOST, "blob.local");
    let sent = signed(head, 4096, KEY);
    assert!(admits(&sent, 4096));
    assert!(!admits(&sent, 4095));
}

#[test]
fn a_key_that_is_not_base64_is_refused_by_its_name_and_never_printed() {
    let broken = secret("not base64!");
    let refused = SharedKeyPresenter
        .present(
            Identity::new("acct", &broken),
            AUTHORIZATION,
            &Channel::clear(),
        )
        .err()
        .expect("a key that is not base64 should be refused");
    assert!(refused.message.contains("party-x.azure"), "{refused}");
    assert!(!refused.message.contains("not base64!"), "{refused}");
    let held = secret(KEY);
    let nobody = SharedKeyPresenter
        .present(Identity::new("", &held), AUTHORIZATION, &Channel::clear())
        .err()
        .expect("a key presented for no account should be refused");
    assert!(nobody.message.contains("for none"), "{nobody}");
    let gate = SharedKeyAuthenticator::new().holding("acct", held);
    assert!(!format!("{gate:?}").contains(KEY), "never the key");
}
