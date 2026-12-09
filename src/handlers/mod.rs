//! Ring buffer callbacks, one per event type.
//!
//! libbpf calls them with each event's bytes. Return 0 to go on; a negative
//! value stops consuming, and `poll` returns it as an error.

pub mod packet_dump;
pub mod tls_plaintext_dump;
