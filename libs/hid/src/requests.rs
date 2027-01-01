//! The USB control requests a driver sends, the first four bytes of their
//! setup packets with the request type lowest: the standard ones, those of
//! HID devices and those of hubs, with the hub port features they name.
//!
//! Attack: none, constants only

pub const GET_DESCRIPTOR: u64 = 0x0680;
pub const DEVICE: u64 = 0x0100;
pub const CONFIGURATION: u64 = 0x0200;
pub const HUB_DESCRIPTOR: u64 = 0x06a0 | 0x2900 << 16;
pub const SUPERSPEED_HUB_DESCRIPTOR: u64 = 0x06a0 | 0x2a00 << 16;
pub const SET_HUB_DEPTH: u64 = 0x0c20;
pub const SET_CONFIGURATION: u64 = 0x0900;
pub const SET_PROTOCOL: u64 = 0x0b21;
pub const SET_IDLE: u64 = 0x0a21;
pub const PORT_STATUS: u64 = 0x00a3;
pub const SET_PORT_FEATURE: u64 = 0x0323;
pub const CLEAR_PORT_FEATURE: u64 = 0x0123;
pub const PORT_POWER: u64 = 8;
pub const RESET_PORT: u64 = 4;
pub const CONNECTION_CHANGE: u64 = 16;
pub const RESET_CHANGE: u64 = 20;
pub const LINK_STATE_CHANGE: u64 = 25;
pub const WARM_RESET: u64 = 28;
pub const WARM_RESET_CHANGE: u64 = 29;
/// The changes a hub port reports after a reset, which are cleared.
pub const USB2_PORT_CHANGES: [u64; 2] = [RESET_CHANGE, CONNECTION_CHANGE];
/// The same for a USB 3 hub's port, after a warm reset.
pub const USB3_PORT_CHANGES: [u64; 4] = [
    RESET_CHANGE,
    CONNECTION_CHANGE,
    WARM_RESET_CHANGE,
    LINK_STATE_CHANGE,
];
