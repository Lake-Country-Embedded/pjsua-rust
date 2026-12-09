//! Safe Rust bindings for PJSIP's PJSUA library.

mod check_sync;
pub mod config;
mod error;
pub mod event;
mod ffi;
mod ffi_helpers;
pub mod media_port;
mod pjsua_app;
pub mod tonegen;
pub mod types;
pub mod version;
#[cfg(feature = "video")]
pub mod video;

pub use config::Config;
pub use error::{check_status, PjError, Result};
pub use event::{DtmfPhase, SipEvent};
pub use ffi_helpers::{pj_str_to_string, PjString};
pub use media_port::{AudioFrame, CustomPort, MediaPort};
pub use pjsua_app::{register_thread, PjsuaApp};
pub use tonegen::{DtmfDigit, ToneDesc, ToneGenerator};
pub use types::*;
#[cfg(feature = "video")]
pub use video::{
    H264Profile, H264ReceiveLimits, PassthroughConfig, VideoHandler, VideoPassthrough,
    VideoStreamInfo,
};
