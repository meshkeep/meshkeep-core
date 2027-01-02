//! Command, response and push codes. Source: MyMesh.cpp, `#define` block at lines 9-133.

pub mod cmd {
    pub const APP_START: u8 = 1; // :9
    pub const GET_DEVICE_TIME: u8 = 5; // :13
    pub const SET_DEVICE_TIME: u8 = 6; // :14
    pub const SEND_CHANNEL_TXT_MSG: u8 = 3; // :11
    pub const SEND_SELF_ADVERT: u8 = 7; // :15
    pub const SYNC_NEXT_MESSAGE: u8 = 10; // :18
    pub const SET_RADIO_PARAMS: u8 = 11; // :19
    pub const SET_RADIO_TX_POWER: u8 = 12; // :20
    pub const RESET_PATH: u8 = 13; // :21
    pub const SET_TUNING_PARAMS: u8 = 21; // :29
    pub const DEVICE_QUERY: u8 = 22; // :30
    pub const GET_CHANNEL: u8 = 31; // :39
    pub const SET_CHANNEL: u8 = 32; // :40
    pub const SEND_TRACE_PATH: u8 = 36; // :44
    pub const GET_TUNING_PARAMS: u8 = 43; // :51
    pub const SEND_RAW_PACKET: u8 = 65; // :67
}

pub mod resp {
    pub const OK: u8 = 0; // :75
    pub const ERR: u8 = 1; // :76
    pub const SENT: u8 = 6; // :81
    pub const SELF_INFO: u8 = 5; // :80
    pub const CHANNEL_MSG_RECV: u8 = 8; // :83
    pub const CURR_TIME: u8 = 9; // :84
    pub const NO_MORE_MESSAGES: u8 = 10; // :85
    pub const DEVICE_INFO: u8 = 13; // :88
    pub const CHANNEL_MSG_RECV_V3: u8 = 17; // :92
    pub const CHANNEL_INFO: u8 = 18; // :93
    pub const TUNING_PARAMS: u8 = 23; // :98
    pub const CHANNEL_DATA_RECV: u8 = 27; // :102
}

pub mod push {
    pub const ADVERT: u8 = 0x80; // :117
    pub const MSG_WAITING: u8 = 0x83; // :120
    pub const RAW_DATA: u8 = 0x84; // :121
    pub const LOG_RX_DATA: u8 = 0x88; // :125
    pub const TRACE_DATA: u8 = 0x89; // :126
    pub const NEW_ADVERT: u8 = 0x8A; // :127
}

/// Pushes have the top bit set (MyMesh.cpp:117-133).
pub fn is_push(code: u8) -> bool {
    code >= 0x80
}
