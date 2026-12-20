// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PIV command and object identifiers shared by the command builders and tracer.

pub(super) const SELECT_APDU: &[u8] = &[
    0,
    ins::SELECT,
    4,
    0,
    0x0b,
    0xa0,
    0,
    0,
    3,
    8,
    0,
    0,
    0x10,
    0,
    1,
    0,
    0,
];
pub(super) const YUBIKEY_VERSION_APDU: &[u8] = &[0, ins::YUBIKEY_VERSION, 0, 0, 0];

pub(super) mod ins {
    pub const SELECT: u8 = 0xa4;
    pub const VERIFY: u8 = 0x20;
    pub const CHANGE_REFERENCE: u8 = 0x24;
    pub const RESET_RETRY: u8 = 0x2c;
    pub const GENERAL_AUTHENTICATE: u8 = 0x87;
    pub const GENERATE_KEY: u8 = 0x47;
    pub const GET_DATA: u8 = 0xcb;
    pub const PUT_DATA: u8 = 0xdb;
    pub const GET_RESPONSE: u8 = 0xc0;
    pub const YUBIKEY_VERSION: u8 = 0xfd;
    pub const YUBIKEY_SERIAL: u8 = 0xf8;
    pub const YUBIKEY_METADATA: u8 = 0xf7;
    pub const YUBIKEY_ATTEST: u8 = 0xf9;
    pub const YUBIKEY_MOVE_DELETE: u8 = 0xf6;
    pub const YUBIKEY_SET_RETRIES: u8 = 0xfa;
    pub const YUBIKEY_RESET: u8 = 0xfb;
    pub const YUBIKEY_SET_MANAGEMENT_KEY: u8 = 0xff;
    pub const YUBIKEY_IMPORT_KEY: u8 = 0xfe;
}

pub(super) mod object {
    pub const CHUID: u32 = 0x5f_c1_02;
    pub const CARD_CAPABILITY: u32 = 0x5f_c1_07;
    pub const KEY_HISTORY: u32 = 0x5f_c1_0c;
}

pub(super) mod tag {
    pub const OBJECT_ID: u8 = 0x5c;
    pub const OBJECT_DATA: u32 = 0x53;
    pub const CERTIFICATE: u32 = 0x70;
    pub const CERTIFICATE_INFO: u32 = 0x71;
    pub const EXTENDED_APDU: u32 = 0x7f66;
    pub const PIN_POLICY: u8 = 0xaa;
    pub const TOUCH_POLICY: u8 = 0xab;

    pub mod authenticate {
        pub const TEMPLATE: u8 = 0x7c;
        pub const RESPONSE: u8 = 0x82;
        pub const CHALLENGE: u8 = 0x81;
        pub const EXPONENTIATION: u8 = 0x85;
    }

    pub mod generate {
        pub const TEMPLATE: u8 = 0xac;
        pub const ALGORITHM: u8 = 0x80;
        pub const PUBLIC_KEY: u32 = 0x7f49;
        pub const MODULUS: u32 = 0x81;
        pub const EXPONENT: u32 = 0x82;
        pub const POINT: u32 = 0x86;
    }

    pub mod discovery {
        pub const TEMPLATE: u32 = 0x7e;
        pub const AID: u32 = 0x4f;
        pub const PIN_POLICY: u32 = 0x5f2f;
    }

    pub mod key_history {
        pub const ON_CARD: u32 = 0xc1;
        pub const OFF_CARD: u32 = 0xc2;
        pub const URL: u32 = 0xf3;
    }
}
