//! Embeddable proxy engine. The caller owns its Tokio runtime and logging subscriber.
mod config;
mod datagram;
mod dns;
mod engine;
mod http;
mod json;
mod meter;
mod proxy;
mod resolve;
mod tun;
mod urltest;
pub mod vless;
mod wire;
pub use config::{Config, ConfigError, MAX_CONFIG_BYTES, SCHEMA};
pub use engine::{Apply, ConnectionInfo, Engine, Mode, Status};
