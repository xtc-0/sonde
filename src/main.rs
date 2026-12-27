mod handles {
    pub mod handle_plaintext;
}

mod loaders {
    pub mod load_network;
    pub mod load_tc;
    pub mod load_uprobe;
}

mod network {
    include!(concat!(env!("OUT_DIR"), "/network.skel.rs"));
}

use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;

use loaders::load_network::load_network;

const IFNAME: &str = "eth0";

/// Set by Ctrl-C.
static EXITING: AtomicBool = AtomicBool::new(false);

extern "C" fn on_ctrl_c(_signal: libc::c_int) {
    EXITING.store(true, Ordering::Relaxed);
}

fn main() -> Result<()> {
    // Without this, Ctrl-C would kill the program before it detaches TC.
    let handler = on_ctrl_c as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: the handler only stores to an atomic.
    unsafe { libc::signal(libc::SIGINT, handler) };

    let mut object = MaybeUninit::uninit();
    // Everything is detached when this is dropped, at the end of main.
    let _network = load_network(&mut object, IFNAME)?;

    println!("Attached on {IFNAME}, Ctrl-C to stop.");
    while !EXITING.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}
