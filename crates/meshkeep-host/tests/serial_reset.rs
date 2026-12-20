//! The RTS reset pulse must use the companion link's own serial handle. A serial port is
//! opened exclusive, so a second open of the same port fails with EBUSY on real hardware.

#![cfg(unix)]

use std::io;

use meshkeep_companion::{StreamTransport, Transport};
use meshkeep_host::depot_cmd::Link;
use tokio_serial::{SerialPort, SerialPortBuilderExt};

#[tokio::test]
async fn reset_pulse_uses_the_open_handle_where_a_second_open_is_busy() {
    let (master, slave) = tokio_serial::SerialStream::pair().expect("pty pair");
    let path = slave.name().expect("slave name");
    drop(slave);
    // Open the slave by path as the companion link does, which takes it exclusive.
    let held = tokio_serial::new(&path, meshkeep_companion::SERIAL_BAUD)
        .open_native_async()
        .expect("open slave");
    let mut link = Link::Serial(StreamTransport::new_serial(held));

    // A second open of the port, which the old pulse did, is refused.
    let second = tokio_serial::new(&path, meshkeep_companion::SERIAL_BAUD).open_native_async();
    let busy = io::Error::from(second.err().expect("second open of the port is exclusive"));
    // serialport keeps no errno, only a coarse kind; the busy open and the ioctl refusal differ.
    assert_eq!(busy.kind(), io::ErrorKind::NotFound);

    // The pulse goes through the link's own handle, so it reaches the modem-control ioctl. A pty
    // has no modem lines, so the ioctl is refused with ENOTTY; a pulse that reopened the port
    // would fail earlier, as the busy open does. A zero hold keeps the test off the wall clock.
    let err = link
        .reset_pulse(0)
        .await
        .expect_err("a pty has no RTS line");
    assert_eq!(err.kind(), io::ErrorKind::Other, "{err}");
    assert_ne!(err.kind(), busy.kind());
    drop(master);
}
