use core::ffi::{c_int, c_void};

/// Ring buffer callback for TLS plaintext events, called from C by libbpf
/// (ring_buffer_sample_fn: `int (*)(void *ctx, void *data, size_t size)`).
///
/// - `extern "C"`: use the C calling convention, so C can call it.
/// - `#[unsafe(no_mangle)]`: keep the symbol name exactly
///   `handle_tls_plaintext`, so the C linker finds it (Rust otherwise mangles
///   names, as C++ does).
/// - `usize` is Rust's `size_t`.
///
/// A panic inside an `extern "C"` function aborts the process instead of
/// unwinding into C.
#[unsafe(no_mangle)]
pub extern "C" fn handle_tls_plaintext(_ctx: *mut c_void, _data: *mut c_void, _size: usize) -> c_int {
    
    0
}
