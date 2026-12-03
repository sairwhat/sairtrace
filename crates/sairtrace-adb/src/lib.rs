#![forbid(unsafe_code)]

mod discovery;
mod process;
mod service;

pub use service::AdbDeviceService;

#[cfg(test)]
mod tests;
