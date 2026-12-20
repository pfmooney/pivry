// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use super::{confirm::ConfirmScope, peer::PeerExe};
use agent_proto::ExtensionMode;
use std::time::Instant;

/// State retained for one client socket. Use a separate value for each connection.
/// Socket peer credentials are supplied internally by the transport and cannot
/// be set by callers handling frames through this public state.
#[derive(Debug, Default)]
pub struct Connection {
    pub(super) extension_mode: Option<ExtensionMode>,
    pub(super) binding: Binding,
    pub(super) denied: bool,
    pub(super) last_confirmation: Option<(ConfirmScope, Instant)>,
    pub(super) peer: Option<PeerIdentity>,
    /// Checked at accept by an agent serving enrolled cards.
    pub(super) exe: Option<PeerExe>,
}

/// OS-reported Unix peer credentials captured when a socket is accepted.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PeerIdentity {
    pub uid: u32,
    pub pid: u32,
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct PeerIdentity;

/// Peer UIDs allowed to connect: root, the agent's effective UID and those
/// added; or any. Peers whose credentials the OS cannot report are refused
/// unless any UID is allowed.
#[derive(Debug, Clone, Default)]
pub struct UidPolicy {
    any: bool,
    users: Vec<u32>,
}

impl UidPolicy {
    pub fn any() -> Self {
        Self {
            any: true,
            users: Vec::new(),
        }
    }

    pub fn allow(&mut self, uid: u32) {
        self.users.push(uid);
    }

    /// `own` is the agent's effective UID.
    pub(crate) fn allows(&self, peer: Option<u32>, own: u32) -> bool {
        self.any || peer.is_some_and(|uid| uid == 0 || uid == own || self.users.contains(&uid))
    }

    /// No users added and not any: the socket is made owner-only;
    /// otherwise it keeps the process umask, as in pivy.
    pub(crate) fn owner_only(&self) -> bool {
        !self.any && self.users.is_empty()
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Binding {
    #[default]
    None,
    Authentication,
    Forwarding,
}

impl Connection {
    pub fn extension_mode(&self) -> Option<ExtensionMode> {
        self.extension_mode
    }

    #[cfg(unix)]
    pub(crate) fn with_peer(peer: Option<PeerIdentity>) -> Self {
        Self {
            peer,
            ..Self::default()
        }
    }

    #[cfg(unix)]
    pub(crate) fn with_exe(self, exe: PeerExe) -> Self {
        Self {
            exe: Some(exe),
            ..self
        }
    }

    pub(super) fn peer_pid(&self) -> Option<u32> {
        #[cfg(unix)]
        return self.peer.map(|peer| peer.pid);
        #[cfg(not(unix))]
        None
    }

    pub(super) fn confirmation_class(&self) -> super::confirm::ConfirmationClass {
        use super::confirm::ConfirmationClass;
        match self.binding {
            Binding::Forwarding => ConfirmationClass::Forwarded,
            Binding::None | Binding::Authentication => ConfirmationClass::Unbound,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::UidPolicy;

    #[test]
    fn uid_policy_allows_root_self_and_added_users() {
        let mut policy = UidPolicy::default();
        assert!(policy.owner_only() && !UidPolicy::any().owner_only());
        assert!(policy.allows(Some(0), 501) && policy.allows(Some(501), 501));
        assert!(!policy.allows(Some(502), 501) && !policy.allows(None, 501));
        policy.allow(502);
        assert!(!policy.owner_only());
        assert!(policy.allows(Some(502), 501) && !policy.allows(Some(503), 501));
        assert!(UidPolicy::any().allows(None, 501) && UidPolicy::any().allows(Some(503), 501));
    }
}
