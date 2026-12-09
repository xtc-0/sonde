//! TLS plaintext events, from the `events` ring buffer.

/// Ring buffer callback for EVENT_TLS_DATA events (`struct tls_event` in
/// src/bpf/network/conn_types.h). Register it with
/// `RingBufferBuilder::add(&skel.maps.events, handle_tls_plaintext)`.
#[allow(dead_code)] // not registered yet: no linked BPF program sends these events
pub fn handle_tls_plaintext(_data: &[u8]) -> i32 {
    0
}
