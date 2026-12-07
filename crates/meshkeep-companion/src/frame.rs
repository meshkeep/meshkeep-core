/// Largest frame the firmware accepts or emits (`MAX_FRAME_SIZE`),
/// src/helpers/BaseSerialInterface.h:5. Writers refuse larger frames
/// (ArduinoSerialInterface.cpp:25, SerialWifiInterface.cpp:22).
pub const MAX_FRAME_SIZE: usize = 176;
/// Largest raw packet `send_raw` accepts: the frame minus the command and priority bytes.
pub const MAX_RAW_PACKET: usize = MAX_FRAME_SIZE - 2;
/// Frame marker, app to radio.
pub const FRAME_TO_RADIO: u8 = b'<';
/// Frame marker, radio to app (SerialWifiInterface.cpp:91).
pub const FRAME_FROM_RADIO: u8 = b'>';

/// Wrap a payload in the serial/TCP header: marker, then u16 little-endian length
/// (ArduinoSerialInterface.cpp:30-33; SerialWifiInterface.cpp:91-93).
pub fn encode_frame(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 3);
    v.push(marker);
    v.push((payload.len() & 0xff) as u8);
    v.push((payload.len() >> 8) as u8);
    v.extend_from_slice(payload);
    v
}
