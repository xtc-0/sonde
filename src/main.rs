mod handles {
    pub mod handle_plaintext;
}

mod network {
    include!(concat!(env!("OUT_DIR"), "/network.skel.rs"));
}

fn main() {
    // begin
}
