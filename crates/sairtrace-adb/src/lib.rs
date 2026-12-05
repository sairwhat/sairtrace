#![forbid(unsafe_code)]

mod discovery;
mod inventory;
mod permissions;
mod process;
mod service;

pub use service::AdbDeviceService;

#[cfg(test)]
mod tests;
