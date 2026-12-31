// Warp's composed routes need additional trait-solving depth on current nightly.
#![recursion_limit = "256"]

pub mod blocker;
mod blocker_utils;
mod ca;
mod cert;
pub mod configuration;
mod control;
mod events;
pub mod filter_diagnostics;
mod filter_list;
mod gui_url;
pub mod logging;
mod management;
mod proxy;
mod response_filter;
mod runtime;
pub mod statistics;
mod supervisor;
mod tls;
#[cfg(feature = "web")]
mod web_gui;

pub use control::{encode_request as encode_control_request, socket_path as control_socket_path};
pub use events::RequestEvent;
pub use management::{
    FilterRefresh, ManagementError, PendingRebuild, PrivaxyHandle, SettingsChange,
};
pub use runtime::PrivaxyServer;
pub use supervisor::{run, run_headless, start_privaxy, start_with_handle};
pub use tls::install_tls_provider;
#[cfg(feature = "web")]
pub use web_gui::WEBAPP_FRONTEND_DIR;

/// Custom `getrandom` backend for the `mips{,el}-unknown-linux-gnu` cross
/// targets.
///
/// getrandom 0.3/0.4's default Linux backend for these targets calls the libc
/// `getrandom()` wrapper, which the cross-toolchain's pre-2.25 glibc does not
/// export — so the binary fails to link (`undefined reference to getrandom`).
/// We point getrandom at its `custom` backend for these triples (see
/// `.cargo/config.toml`) and service it here with the raw `SYS_getrandom`
/// syscall. The syscall is independent of the libc version, so the resulting
/// binary still runs on the old-glibc routers we target; pre-3.17 kernels that
/// lack the syscall fall back to `/dev/urandom`, matching getrandom 0.2's old
/// behavior. musl MIPS and every non-MIPS target keep getrandom's stock
/// backend and never reach this code.
#[cfg(all(target_os = "linux", target_arch = "mips", target_env = "gnu"))]
#[no_mangle]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    let mut filled = 0usize;
    while filled < len {
        let ret = libc::syscall(libc::SYS_getrandom, dest.add(filled), len - filled, 0u32);
        if ret < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                // Interrupted before any bytes were read; retry.
                Some(libc::EINTR) => continue,
                // Kernel predates getrandom(2) (pre-3.17): use /dev/urandom.
                Some(libc::ENOSYS) => return urandom_fallback(dest, len),
                _ => return Err(getrandom::Error::UNEXPECTED),
            }
        }
        filled += ret as usize;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "mips", target_env = "gnu"))]
unsafe fn urandom_fallback(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    use std::io::Read;

    let buf = std::slice::from_raw_parts_mut(dest, len);
    let mut file = std::fs::File::open("/dev/urandom").map_err(|_| getrandom::Error::UNEXPECTED)?;
    file.read_exact(buf)
        .map_err(|_| getrandom::Error::UNEXPECTED)?;
    Ok(())
}
