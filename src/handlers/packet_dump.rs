//! Hex dump of the packets the TC programs send through the `rb` ring buffer.

use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::{mem, ptr};

use crate::network::types;

// From src/bpf/events/events_net.h: macros are not in BTF, so the skeleton
// does not carry them.
const PACKET_DIR_INGRESS: u8 = 0;
const PACKET_DIR_EGRESS: u8 = 1;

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
    // The BPF side always reserves a whole struct packet.
    if data.len() < mem::size_of::<types::packet>() {
        eprintln!("[ERROR] Corrupt event size: {} bytes", data.len());
        return 0;
    }

    // SAFETY: `data` holds at least one packet's bytes, read_unaligned needs no
    // alignment, and every field is an integer, so any bytes make a valid packet.
    let packet = unsafe { ptr::read_unaligned(data.as_ptr().cast::<types::packet>()) };

    let dir_str = match packet.direction {
        PACKET_DIR_INGRESS => "IN  (Ingress)",
        PACKET_DIR_EGRESS => "OUT (Egress)",
        _ => "UNKNOWN",
    };

    // Build the whole event, then write it at once: output errors (e.g. a
    // closed pipe) are ignored, so they never panic inside the callback.
    let mut out = String::new();
    out.push_str("\n================ [ PACKET EVENT ] ================\n");
    let _ = writeln!(out, "Direction : {dir_str}");
    let _ = writeln!(out, "Length    : {} bytes", packet.length);
    out.push_str("Payload Dump:\n");

    // Clamp to the bytes actually captured.
    let dump_len = (packet.length as usize).min(packet.data.len());
    hex_dump(&mut out, &packet.data[..dump_len]);

    out.push_str("==================================================\n");
    let _ = io::stdout().lock().write_all(out.as_bytes());
    0
}
