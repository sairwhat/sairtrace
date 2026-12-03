#![forbid(unsafe_code)]

mod discovery;
mod inventory;
mod process;
mod service;

pub use service::AdbDeviceService;

#[cfg(test)]
mod tests;
