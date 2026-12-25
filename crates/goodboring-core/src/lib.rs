//! Security-sensitive, platform-independent primitives for BoringSuccessVPN.
//!
//! This crate deliberately does not provide a packet-tunnel data plane. The
//! caller must apply policy before forwarding any bytes to a destination.

pub mod boringfail;
pub mod client_hello;
pub mod policy;
pub mod tls12;
pub mod upstream;

pub use client_hello::{ClientHello, ClientHelloDecoder, ClientHelloError};
pub use policy::{
    Action, DropReason, FlowPolicy, PassThroughReason, PolicyConfig, ProtectionMode, TlsStackClass,
};
