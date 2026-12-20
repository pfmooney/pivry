// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Runtime policy for retaining a verified PIN.

use crate::PinCode;
use std::sync::Arc;

/// The PIN kept after a successful operation, while the policy allows it.
/// A job granted it holds a share until the job ends.
#[derive(Default)]
pub(super) struct PinCache {
    pin: Option<Arc<PinCode>>,
}

impl PinCache {
    pub(super) fn get(&self) -> Option<&PinCode> {
        self.pin.as_deref()
    }

    pub(super) fn grant(&self) -> Option<Arc<PinCode>> {
        self.pin.clone()
    }

    pub(super) fn store(&mut self, pin: PinCode) {
        self.pin = Some(Arc::new(pin));
    }

    /// Wipe the PIN; true if one was held.
    pub(super) fn clear(&mut self) -> bool {
        self.pin.take().is_some()
    }
}

#[cfg(test)]
mod tests {
    use crate::{SecretBuffer, Slot, SlotFilter, agent::tests::*, card::CardSource, ssh};
    use agent_proto::Request;
    use buffers::{ByteView, ProtectedSlice};
    use piv::test_support::SimKey;

    #[test]
    fn pin_lifecycle_and_card_loss() {
        let mut a = agent(false);
        assert_eq!(unlock(&mut a, b""), FAIL);
        assert_eq!(unlock(&mut a, b"wrong"), FAIL);
        assert_eq!(retries(&mut a), 2);
        assert_eq!(unlock(&mut a, PIN), OK);
        assert_eq!(unlock(&mut a, b""), OK);
        assert_eq!(unlock(&mut a, b"bad"), FAIL);
        assert_eq!(unlock(&mut a, b""), OK);
        assert_eq!(retries(&mut a), 3);
        assert_eq!(unlock(&mut a, b"99999"), FAIL);
        assert_eq!(unlock(&mut a, b""), FAIL);
        assert_eq!(unlock(&mut a, PIN), OK);
        source(&mut a, |s| s.present = false);
        assert_eq!(a.handle(Request::Identities).bytes(), FAIL);
        assert_eq!(unlock(&mut a, b""), FAIL);
        source(&mut a, |s| s.present = true);
        assert_eq!(unlock(&mut a, PIN), OK);
        let ignored = SecretBuffer::copy_from(&a.arena, b"ignored").unwrap();
        assert_eq!(
            a.handle(Request::Lock(ProtectedSlice::full(&ignored)))
                .bytes(),
            OK
        );
        assert_eq!(unlock(&mut a, b""), FAIL);
        assert_eq!(unlock(&mut a, PIN), OK);
        assert_eq!(a.handle(Request::RemoveAll).bytes(), OK);
        assert_eq!(unlock(&mut a, b""), FAIL);
        assert_identities(&a.handle(Request::Identities), 2);
        // Every verification ended its transaction with a reset.
        assert_eq!(source(&mut a, |s| s.resets), 4);
    }
    #[test]
    fn listing_and_sign_policy() {
        let mut a = agent(false);
        let listing = a.handle(Request::Identities);
        assert_identities(&listing, 2);
        let position = |comment: &[u8]| {
            listing
                .bytes()
                .windows(comment.len())
                .position(|w| w == comment)
                .unwrap()
        };
        assert!(position(b"PIV_slot_9A CN=sim-9a") < position(b"PIV_slot_9D CN=sim-9d"));
        let (auth, management) = (
            key(&mut a, Slot::AUTHENTICATION),
            key(&mut a, Slot::KEY_MANAGEMENT),
        );
        assert_eq!(unlock(&mut a, PIN), OK);
        assert_eq!(sign(&mut a, &management), FAIL);
        assert_eq!(sign(&mut a, b"missing"), FAIL);
        assert!(signed(&sign(&mut a, &auth), &auth));
        // A PIN changed elsewhere fails the cached one and clears it.
        change_pin(&mut a);
        assert_eq!(sign(&mut a, &auth), FAIL);
        assert_eq!(unlock(&mut a, b""), FAIL);
        let mut a = agent(true);
        unlock(&mut a, PIN);
        assert!(signed(&sign(&mut a, &management), &management));
    }

    #[test]
    fn malformed_agent_requests_fail() {
        let mut a = agent(false);
        for body in [&[255][..], &[13][..]] {
            let bytes = [0, 0, 0, 1, body[0]];
            let guarded = SecretBuffer::copy_from(&crate::Arena::new().unwrap(), &bytes).unwrap();
            assert_eq!(
                a.handle_protected_frame_with_connection(
                    &mut crate::Connection::default(),
                    &guarded,
                )
                .bytes(),
                FAIL
            );
        }
    }

    #[test]
    fn signing_uses_pinned_listing() {
        let mut a = agent(false);
        let auth = key(&mut a, Slot::AUTHENTICATION);
        unlock(&mut a, PIN);
        insert(&mut a, Slot::try_from(0x82).unwrap(), SimKey::p256(3));
        let retired = key(&mut a, Slot::try_from(0x82).unwrap());
        assert!(signed(&sign(&mut a, &retired), &retired));
        // Keys added after the listing are unknown until the next one.
        insert(&mut a, Slot::try_from(0x83).unwrap(), SimKey::ed25519(4));
        let ed25519 = source(&mut a, |source| {
            source.with_session(|s| Ok(s.identity(Slot::try_from(0x83).unwrap())?))
        });
        let ed25519 = ssh::identity(&ed25519.unwrap()).unwrap().key_blob;
        assert_eq!(sign(&mut a, &ed25519), FAIL);
        a.handle(Request::Identities);
        assert!(signed(&sign(&mut a, &ed25519), &ed25519));
        // A replaced key fails as a changed card, dropping the cached PIN.
        insert(&mut a, Slot::AUTHENTICATION, SimKey::p256(5));
        assert_eq!(sign(&mut a, &auth), FAIL);
        assert_eq!(unlock(&mut a, b""), FAIL);
    }

    #[test]
    fn slot_filter_limits_listing_and_signing() {
        let mut filter = SlotFilter::default();
        filter.apply("!all,auth").unwrap();
        assert!(filter.allows(Slot::AUTHENTICATION));
        assert!(!filter.allows(Slot::KEY_MANAGEMENT));
        assert!(filter.apply("bogus").is_err());
        let mut a = agent(true);
        a.set_slot_filter(filter);
        let listing = a.handle(Request::Identities);
        assert!(listing.bytes().windows(11).any(|w| w == b"PIV_slot_9A"));
        assert!(!listing.bytes().windows(11).any(|w| w == b"PIV_slot_9D"));
        let (auth, management) = (
            key(&mut a, Slot::AUTHENTICATION),
            key(&mut a, Slot::KEY_MANAGEMENT),
        );
        unlock(&mut a, PIN);
        assert_eq!(sign(&mut a, &management), FAIL);
        assert!(signed(&sign(&mut a, &auth), &auth));
    }

    #[test]
    fn reconnect_without_card_auth_drops_the_cached_pin() {
        let mut a = agent(false);
        let auth = key(&mut a, Slot::AUTHENTICATION);
        assert_eq!(unlock(&mut a, PIN), OK);
        source(&mut a, |s| s.reconnect = true);
        assert_identities(&a.handle(Request::Identities), 2);
        assert_eq!(unlock(&mut a, b""), FAIL);

        // A swapped card never sees the cached PIN.
        assert_eq!(unlock(&mut a, PIN), OK);
        change_pin(&mut a);
        source(&mut a, |s| s.reconnect = true);
        let before = source(&mut a, |s| s.card.apdu_log().len());
        assert_eq!(sign(&mut a, &auth), FAIL);
        assert!(
            source(&mut a, |s| s.card.apdu_log().to_vec())[before..]
                .iter()
                .all(|&(ins, _, _)| ins != 0x20),
            "a reconnected unpinned card must not receive cached VERIFY"
        );
        assert_eq!(retries(&mut a), 3);
        assert_eq!(unlock(&mut a, b""), FAIL);
    }

    #[test]
    fn card_auth_keeps_the_cached_pin_across_reconnects() {
        let mut a = agent(false);
        insert(&mut a, Slot::CARD_AUTHENTICATION, SimKey::p256(3));
        pin_card_auth(&mut a, Slot::CARD_AUTHENTICATION);
        let auth = key(&mut a, Slot::AUTHENTICATION);
        assert_eq!(unlock(&mut a, PIN), OK);
        source(&mut a, |s| s.reconnect = true);
        assert!(signed(&sign(&mut a, &auth), &auth));
        assert_eq!(unlock(&mut a, b""), OK);

        insert(&mut a, Slot::CARD_AUTHENTICATION, SimKey::p256(4));
        source(&mut a, |s| s.reconnect = true);
        assert_eq!(sign(&mut a, &auth), FAIL);
        assert_eq!(unlock(&mut a, b""), FAIL);
    }

    #[test]
    fn disabling_cache_wipes_an_existing_pin() {
        let mut a = agent(false);
        assert_eq!(unlock(&mut a, PIN), OK);
        assert_eq!(unlock(&mut a, b""), OK);
        a.set_pin_cache(false);
        assert_eq!(unlock(&mut a, b""), FAIL);
        a.set_pin_cache(true);
        assert_eq!(unlock(&mut a, b""), FAIL);
    }
}
