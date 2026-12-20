// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! APDU tracing redacts secrets on the real transmit path.
//!
//! tracing's callsite interest cache and max level hint are process-global,
//! so subscribers installed concurrently on different threads can disturb
//! each other. This file is its own test binary, and every test here
//! captures through [`captured`], which serializes them.

use buffers::{Arena, SecretBuffer};
use piv::{
    ManagementAlgorithm, ManagementKey, PinCode, PinCodeRef, Session,
    test_support::{OK, Script, admin_auth, admin_key, get_data},
};
use std::io::Write;
use std::sync::{Arc, Mutex, PoisonError};

const PINFO: [u8; 3] = [0x5f, 0xc1, 0x09];

#[derive(Clone)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Held while a scoped subscriber is installed.
static SUBSCRIBER: Mutex<()> = Mutex::new(());

/// Runs `f` under a subscriber at `level` and returns what it logged.
fn captured(level: tracing::Level, f: impl FnOnce()) -> String {
    // A failed test only poisons the lock; the next can still run.
    let _serial = SUBSCRIBER.lock().unwrap_or_else(PoisonError::into_inner);
    let output = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let bytes = output.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

fn verify_secret_pin() {
    let arena = Arena::new().unwrap();
    let verify = [&[0, 0x20, 0, 0x80, 8][..], b"SECRET12"].concat();
    let mut script = Script::selected([(verify, [&b"PRIVATE_RESPONSE"[..], &OK].concat())]);
    let pin = PinCode::from_buffer(SecretBuffer::copy_from(&arena, b"SECRET12").unwrap()).unwrap();
    let mut session = Session::select(&mut script, &arena).unwrap();
    session.verify_pin(PinCodeRef::Application, &pin).unwrap();
    drop(session);
    script.finish();
}

fn read_printed_information() {
    let arena = Arena::new().unwrap();
    let response = [&b"saved_admin_key"[..], &OK].concat();
    let mut script = Script::selected([(get_data(&PINFO), response)]);
    let mut session = Session::select(&mut script, &arena).unwrap();
    // The body is not a valid object; only what gets traced matters here.
    let _ = session.printed_information();
    drop(session);
    script.finish();
}

#[test]
fn verify_is_redacted_at_trace() {
    let output = captured(tracing::Level::TRACE, verify_secret_pin);
    assert!(output.contains("PIV APDU request"), "{output}");
    assert!(output.contains("<payload redacted>"), "{output}");
    assert!(output.contains("status=36864"), "{output}");
    assert!(!output.contains("SECRET12"), "{output}");
    assert!(!output.contains("PRIVATE_RESPONSE"), "{output}");
}

#[test]
fn apdus_are_not_traced_at_debug() {
    let output = captured(tracing::Level::DEBUG, verify_secret_pin);
    assert!(!output.contains("PIV APDU"), "{output}");
}

#[test]
fn get_data_shows_object_but_not_body() {
    let output = captured(tracing::Level::TRACE, read_printed_information);
    assert!(output.contains("get_data object=5fc109"), "{output}");
    assert!(!output.contains("saved_admin_key"), "{output}");
}

fn authenticate_aes_management_key() {
    let arena = Arena::new().unwrap();
    let mut script = Script::selected(admin_auth());
    let key = SecretBuffer::copy_from(&arena, &admin_key()).unwrap();
    let key = ManagementKey::from_buffer(ManagementAlgorithm::Aes192, key).unwrap();
    let mut session = Session::select(&mut script, &arena).unwrap();
    session.authenticate(&key).unwrap();
    drop(session);
    script.finish();
}

#[test]
fn aes_management_auth_shows_header_but_not_cryptogram() {
    let output = captured(tracing::Level::TRACE, authenticate_aes_management_key);
    assert!(output.contains("header=00870a9b lc=4"), "{output}");
    assert!(output.contains("header=00870a9b lc=20"), "{output}");
    assert!(!output.contains("apdu_unclassified"), "{output}");
    assert!(!output.contains("dda97c"), "{output}");
}
