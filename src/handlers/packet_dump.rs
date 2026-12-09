//! Hex dump of the packets the TC programs send through the `rb` ring buffer.

use std::fmt::Write as _;
use std::io::{self, Write as _};

// From src/bpf/events/events_net.h.
const PACKET_DIR_INGRESS: u8 = 0;
const PACKET_DIR_EGRESS: u8 = 1;
const MAX_PACKET_LEN: usize = 1522;

/// struct packet { __u8 direction; __u8 pad[3]; __u32 length; __u8 data[MAX_PACKET_LEN]; }
/// The type isn't in the object's BTF (only BPF-internal code uses it), so the
/// skeleton has no Rust version of it; read the fields at their C offsets.
const DIRECTION_OFFSET: usize = 0;
const LENGTH_OFFSET: usize = 4;
const DATA_OFFSET: usize = 8;

fn hex_dump(out: &mut String, buf: &[u8]) {
    for (row, chunk) in buf.chunks(16).enumerate() {
        // Offset
        let _ = write!(out, "  {:04x}:  ", row * 16);

        // Hex bytes (grouped in 8s for readability)
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => {
                    let _ = write!(out, "{b:02x} ");
                }
                None => out.push_str("   "),
            }
            if j == 7 {
                out.push(' ');
            }
        }

        // ASCII representation
        out.push_str(" |");
        for j in 0..16 {
            out.push(match chunk.get(j) {
                Some(&b) if (0x20..0x7f).contains(&b) => b as char,
                Some(_) => '.',
                None => ' ',
            });
        }
        out.push_str("|\n");
    }
}

/// Ring buffer callback for `struct packet` events.
pub fn handle_packet(data: &[u8]) -> i32 {
    // Undersized event: not even the header is there.
    if data.len() < DATA_OFFSET {
        eprintln!("[ERROR] Corrupt event size: {} bytes", data.len());
        return 0;
    }

    let direction = data[DIRECTION_OFFSET];
    let length = u32::from_ne_bytes(data[LENGTH_OFFSET..DATA_OFFSET].try_into().unwrap());
    let payload = &data[DATA_OFFSET..];

    let dir_str = match direction {
        PACKET_DIR_INGRESS => "IN  (Ingress)",
        PACKET_DIR_EGRESS => "OUT (Egress)",
        _ => "UNKNOWN",
    };

    // Build the whole event, then write it at once: output errors (e.g. a
    // closed pipe) are ignored, so they never panic inside the callback.
    let mut out = String::new();
    out.push_str("\n================ [ PACKET EVENT ] ================\n");
    let _ = writeln!(out, "Direction : {dir_str}");
    let _ = writeln!(out, "Length    : {length} bytes");
    out.push_str("Payload Dump:\n");

    // Clamp to the bytes actually captured.
    let dump_len = (length as usize).min(MAX_PACKET_LEN).min(payload.len());
    hex_dump(&mut out, &payload[..dump_len]);

    out.push_str("==================================================\n");
    let _ = io::stdout().lock().write_all(out.as_bytes());
    0
}
