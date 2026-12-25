// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Frames over any byte stream, made for serial ports: a Bluetooth RFCOMM
//! device, a USB serial cable or a radio modem.
//!
//! Each record is `"EYS1"`, a `u32` big-endian length, then the frame. A reader
//! that joins in the middle skips to the next marker. A record of length zero
//! asks the other side to drop the link and start over.
//!
//! **This adapter does not encrypt;** wrap it in a secure link.

use crate::{lock, Inbox, MAX_FRAME_LEN};
use bytes::Bytes;
use eyabt_transport::{LinkCaps, Transport, TransportError};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"EYS1";
const HEADER: usize = 8;
const INBOX_CAPACITY: usize = 256;
/// Bytes waiting for a slow port before `send` has to wait.
const MAX_QUEUED_BYTES: usize = 2 * MAX_FRAME_LEN;
/// A port that takes nothing for this long is treated as gone.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// A link over a pair of byte streams.
pub struct StreamLink {
    /// Records for the writer thread, so a stuck port never blocks the caller
    /// for long.
    outbox: mpsc::Sender<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    inbox: Inbox,
    closed: Arc<AtomicBool>,
}

impl StreamLink {
    /// `reader` may return `Ok(0)` when nothing has arrived yet (a serial port
    /// with a read timeout); only an error ends the link.
    pub fn new(reader: impl Read + Send + 'static, writer: impl Write + Send + 'static) -> Self {
        let inbox: Inbox = Arc::default();
        let closed = Arc::new(AtomicBool::new(false));
        {
            let inbox = inbox.clone();
            let closed = closed.clone();
            thread::spawn(move || read_loop(reader, &inbox, &closed));
        }
        let (outbox, records) = mpsc::channel();
        let queued = Arc::new(AtomicUsize::new(0));
        {
            let queued = queued.clone();
            let closed = closed.clone();
            thread::spawn(move || write_loop(writer, &records, &queued, &closed));
        }
        Self {
            outbox,
            queued,
            inbox,
            closed,
        }
    }

    /// Open a serial device in raw mode. Uses `stty`, so Unix only.
    pub fn open_serial(device: &Path) -> io::Result<Self> {
        if !cfg!(unix) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "serial links are supported on Linux and Unix only",
            ));
        }
        let file = OpenOptions::new().read(true).write(true).open(device)?;
        // Without raw mode the terminal layer rewrites bytes. The 0.1 s read
        // timeout lets the reader thread notice that the link was closed.
        let status = Command::new("stty")
            .args(["raw", "-echo", "min", "0", "time", "1"])
            .stdin(Stdio::from(file.try_clone()?))
            .status()?;
        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a serial device", device.display()),
            ));
        }
        Ok(Self::new(file.try_clone()?, file))
    }

    /// Ask the other side to start over.
    pub fn send_reset(&self) -> Result<(), TransportError> {
        self.write_record(&[])
    }

    fn write_record(&self, frame: &[u8]) -> Result<(), TransportError> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(TransportError::Closed);
        }
        let too_large = TransportError::TooLarge {
            len: frame.len(),
            mtu: MAX_FRAME_LEN,
        };
        let Ok(len) = u32::try_from(frame.len()) else {
            return Err(too_large);
        };
        if frame.len() > MAX_FRAME_LEN {
            return Err(too_large);
        }
        let mut out = Vec::with_capacity(HEADER + frame.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(frame);
        let start = Instant::now();
        while self.queued.load(Ordering::SeqCst) + out.len() > MAX_QUEUED_BYTES {
            if start.elapsed() >= WRITE_TIMEOUT {
                self.closed.store(true, Ordering::SeqCst);
            }
            if self.closed.load(Ordering::SeqCst) {
                return Err(TransportError::Closed);
            }
            thread::sleep(Duration::from_millis(2));
        }
        self.queued.fetch_add(out.len(), Ordering::SeqCst);
        self.outbox.send(out).map_err(|_| TransportError::Closed)
    }
}

/// Ends when the link is dropped (after writing what was queued) or the port fails.
fn write_loop(
    mut writer: impl Write,
    records: &mpsc::Receiver<Vec<u8>>,
    queued: &AtomicUsize,
    closed: &AtomicBool,
) {
    for record in records {
        if writer
            .write_all(&record)
            .and_then(|()| writer.flush())
            .is_err()
        {
            closed.store(true, Ordering::SeqCst);
            return;
        }
        queued.fetch_sub(record.len(), Ordering::SeqCst);
    }
}

impl Drop for StreamLink {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

fn read_loop(mut reader: impl Read, inbox: &Inbox, closed: &AtomicBool) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !closed.load(Ordering::SeqCst) {
        if lock(inbox).len() >= INBOX_CAPACITY {
            thread::sleep(Duration::from_millis(2));
            continue;
        }
        match reader.read(&mut chunk) {
            Ok(0) => thread::sleep(Duration::from_millis(5)),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if !take_records(&mut buf, inbox) {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }
    closed.store(true, Ordering::SeqCst);
}

/// Move complete records from `buf` to the inbox. `false` on a reset.
fn take_records(buf: &mut Vec<u8>, inbox: &Inbox) -> bool {
    loop {
        let Some(start) = buf.windows(MAGIC.len()).position(|w| w == MAGIC) else {
            // Keep a possible partial marker.
            let keep = buf.len().min(MAGIC.len() - 1);
            buf.drain(..buf.len() - keep);
            return true;
        };
        buf.drain(..start);
        let Some(len) = buf.get(4..HEADER).and_then(|b| b.try_into().ok()) else {
            return true;
        };
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_FRAME_LEN {
            buf.drain(..MAGIC.len()); // not a real record
            continue;
        }
        if len == 0 {
            buf.drain(..HEADER);
            return false;
        }
        if buf.len() < HEADER + len {
            return true;
        }
        lock(inbox).push_back(Bytes::copy_from_slice(&buf[HEADER..HEADER + len]));
        buf.drain(..HEADER + len);
    }
}

impl Transport for StreamLink {
    fn caps(&self) -> LinkCaps {
        LinkCaps {
            mtu: MAX_FRAME_LEN,
            reliable: true,
        }
    }

    fn send(&self, frame: Bytes) -> Result<(), TransportError> {
        if frame.is_empty() {
            return Err(TransportError::TooLarge {
                len: 0,
                mtu: MAX_FRAME_LEN,
            });
        }
        self.write_record(&frame)
    }

    fn try_recv(&self) -> Result<Option<Bytes>, TransportError> {
        if let Some(frame) = lock(&self.inbox).pop_front() {
            return Ok(Some(frame));
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(TransportError::Closed);
        }
        Ok(None)
    }

    fn is_open(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(input: &[u8]) -> (Vec<Vec<u8>>, bool) {
        let inbox: Inbox = Arc::default();
        let mut buf = Vec::new();
        let mut alive = true;
        for byte in input {
            buf.push(*byte);
            alive = take_records(&mut buf, &inbox);
            if !alive {
                break;
            }
        }
        let out = lock(&inbox).iter().map(|b| b.to_vec()).collect();
        (out, alive)
    }

    fn record(data: &[u8]) -> Vec<u8> {
        [&MAGIC[..], &(data.len() as u32).to_be_bytes(), data].concat()
    }

    #[test]
    fn skips_noise_and_reads_byte_by_byte() {
        let mut input = b"AT+OK\r\nEY".to_vec();
        input.extend(record(b"one"));
        input.extend(b"junk");
        input.extend(record(b"two"));
        let (got, alive) = records(&input);
        assert_eq!(got, vec![b"one".to_vec(), b"two".to_vec()]);
        assert!(alive);
    }

    #[test]
    fn a_huge_length_is_noise_and_zero_is_a_reset() {
        let mut input = [&MAGIC[..], &u32::MAX.to_be_bytes()].concat();
        input.extend(record(b"ok"));
        input.extend(record(b""));
        let (got, alive) = records(&input);
        assert_eq!(got, vec![b"ok".to_vec()]);
        assert!(!alive);
    }

    #[test]
    fn a_stuck_port_does_not_block_the_caller_forever() {
        struct Stuck;
        impl Write for Stuck {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                thread::sleep(Duration::from_secs(600));
                Ok(0)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let link = StreamLink::new(io::empty(), Stuck);
        let frame = Bytes::from(vec![1u8; MAX_FRAME_LEN / 2]);
        let start = Instant::now();
        while link.send(frame.clone()).is_ok() {}
        assert!(start.elapsed() < WRITE_TIMEOUT * 2);
        assert!(!link.is_open());
    }
}
