//! RAII singleton wrapper around the PJSUA library lifecycle.
//!
//! [`PjsuaApp`] manages pjsua_create / pjsua_init / pjsua_start / pjsua_destroy
//! and exposes safe wrappers for the most commonly used PJSUA operations.

use std::os::raw::{c_char, c_int, c_uint};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc;
use tracing::{debug, info, warn};

// pjsip_tsx_set_timers is in pjsip/sip_transaction.h but not picked up
// by bindgen from the pjsua.h wrapper. Declare it manually.
extern "C" {
    fn pjsip_tsx_set_timers(t1: c_uint, t2: c_uint, t4: c_uint, td: c_uint);
}

// Runtime DNS resolver update. Not in the bindgen allowlist — declared
// manually alongside a local opaque type for `pj_dns_resolver` so we
// don't need to pull in all of `pjlib-util/resolver.h`.
#[repr(C)]
pub struct pj_dns_resolver {
    _opaque: [u8; 0],
}
extern "C" {
    fn pjsip_endpt_get_resolver(endpt: *mut ffi::pjsip_endpoint) -> *mut pj_dns_resolver;
    /// `pj_dns_resolver_set_ns(resolver, count, servers, ports)` — update
    /// the nameserver list on an existing resolver. `ports` may be null,
    /// in which case DNS defaults to port 53 for every entry. PJSIP takes
    /// internal copies of `servers[*]`, so the caller's backing strings
    /// don't need to outlive this call.
    fn pj_dns_resolver_set_ns(
        resolver: *mut pj_dns_resolver,
        count: c_uint,
        servers: *const ffi::pj_str_t,
        ports: *const c_uint,
    ) -> i32;
}

use crate::check_sync;
use crate::error::{check_status, make_pj_error, PjError, Result};
use crate::event::{self, SipEvent};
use crate::ffi;
use crate::ffi_helpers::{pj_str_to_string, PjString};
use crate::types::*;

/// Guard against double initialisation.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Flag for `pjsua_call_reinvite` to take a call off hold.
const PJSUA_CALL_UNHOLD: u32 = 1;

/// `pjsua_call_setting` flag: apply `media_dir`.
const PJSUA_CALL_SET_MEDIA_DIR: u32 = 128;

/// PJSIP log callback that bridges native C logs into the Rust `log` crate.
///
/// Maps PJSIP log levels to log levels:
///   1 = error, 2 = warn, 3 = info, 4 = debug, 5+ = trace
///
/// Raw SIP message dumps are the exception: PJSIP emits them at level 4
/// alongside ordinary diagnostics, but they are far more voluminous and only
/// wanted at the most verbose setting, so they are demoted to `trace!`.
///
/// This replaces PJSIP's default console output so all SIP protocol messages
/// (including SDP) flow through the structured logging system with correct
/// severity levels and without duplicated timestamps.
unsafe extern "C" fn pjsip_log_cb(level: c_int, data: *const c_char, len: c_int) {
    if data.is_null() || len <= 0 {
        return;
    }
    // SAFETY: PJSIP guarantees `data` points to `len` valid bytes.
    let slice = unsafe { std::slice::from_raw_parts(data as *const u8, len as usize) };
    let msg = String::from_utf8_lossy(slice);
    // Trim trailing newline and PJSIP's leading timestamp (format: "HH:MM:SS.mmm")
    let msg = msg.trim();
    let msg = if msg.len() > 16 && msg.as_bytes().get(2) == Some(&b':') {
        // Skip "HH:MM:SS.mmm" + whitespace prefix
        msg.get(16..).map(|s| s.trim_start()).unwrap_or(msg)
    } else {
        msg
    };

    match level {
        1 => log::error!(target: "pjsip", "{msg}"),
        2 => log::warn!(target: "pjsip", "{msg}"),
        3 => log::info!(target: "pjsip", "{msg}"),
        4 if is_sip_message_dump(msg) => log::trace!(target: "pjsip", "{msg}"),
        4 => log::debug!(target: "pjsip", "{msg}"),
        _ => log::trace!(target: "pjsip", "{msg}"),
    }
}

/// Whether a level-4 line is one of `mod-pjsua-log`'s message dumps.
///
/// Matches the terminator rather than the `TX`/`RX` prefix, which PJSIP
/// precedes with a source tag before the callback sees it.
fn is_sip_message_dump(msg: &str) -> bool {
    msg.contains("--end msg--")
}

/// Route PJSIP output through [`pjsip_log_cb`] at the given level.
///
/// `log_writer` only invokes the callback when `level <= console_level`, so the
/// two are set together; `console_level = 0` would disable it entirely. Shared
/// by init and [`PjsuaApp::set_log_level`] so a reconfigure cannot drop `cb`
/// and hand logging back to PJSIP's stdout writer.
fn build_logging_config(level: u32) -> ffi::pjsua_logging_config {
    let mut log_cfg: ffi::pjsua_logging_config = Default::default();
    unsafe { ffi::pjsua_logging_config_default(&mut log_cfg) };
    log_cfg.level = level;
    log_cfg.console_level = level;
    log_cfg.cb = Some(pjsip_log_cb);
    log_cfg
}

/// RAII wrapper around the PJSUA library.
///
/// Only one instance may exist at a time. Creating a second instance while
/// the first is alive returns [`PjError::AlreadyInitialized`].
///
/// Dropping the value calls `pjsua_destroy()`.
///
/// # Thread Safety
///
/// `PjsuaApp` is `Send + Sync`. The PJSUA API (as opposed to lower-level
/// PJSIP/PJLIB APIs) is designed for multi-threaded use — all public
/// functions acquire PJSIP's internal mutex before accessing shared state.
/// This makes it safe to share a `PjsuaApp` across threads via `Arc`.
pub struct PjsuaApp {
    _private: (), // prevent external construction
}

// SAFETY: PJSUA functions (pjsua_*) acquire PJSIP's internal locking before
// accessing shared state. The PJSUA layer is explicitly designed for
// multi-threaded applications — see PJSIP documentation on thread safety.
// This allows `Arc<PjsuaApp>` to be shared across Tokio tasks in the daemon.
unsafe impl Sync for PjsuaApp {}

impl std::fmt::Debug for PjsuaApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PjsuaApp")
    }
}

impl PjsuaApp {
    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    /// Initialise PJSUA and return the app handle together with a receiver
    /// for SIP events.
    ///
    /// # Errors
    ///
    /// Returns `PjError::AlreadyInitialized` on double-init, or forwards
    /// any PJSIP error from the underlying C calls.
    pub fn new(config: PjsuaConfig) -> Result<(Self, mpsc::UnboundedReceiver<SipEvent>)> {
        // Atomically check-and-set.
        if INITIALIZED.swap(true, Ordering::SeqCst) {
            return Err(PjError::AlreadyInitialized);
        }

        // Set up the event channel.
        let (tx, rx) = mpsc::unbounded_channel();
        event::set_event_sender(tx);

        // --- pjsua_create ---
        let status = unsafe { ffi::pjsua_create() };
        if status != 0 {
            INITIALIZED.store(false, Ordering::SeqCst);
            return Err(make_pj_error(status));
        }
        debug!("pjsua_create OK");

        // --- config_default ---
        let mut ua_cfg: ffi::pjsua_config = Default::default();
        unsafe { ffi::pjsua_config_default(&mut ua_cfg) };

        // Install callbacks.
        // Use on_reg_state2 (not on_reg_state) so we can read cbparam.reason
        // for transport-level error text (TLS verify, ECONNREFUSED, ...).
        ua_cfg.cb.on_reg_state2 = Some(event::on_reg_state2);
        ua_cfg.cb.on_incoming_call = Some(event::on_incoming_call);
        ua_cfg.cb.on_call_state = Some(event::on_call_state);
        ua_cfg.cb.on_call_media_state = Some(event::on_call_media_state);
        // on_dtmf_event replaces on_dtmf_digit2 for both RFC 2833 and SIP INFO.
        ua_cfg.cb.on_dtmf_event = Some(event::on_dtmf_event);
        ua_cfg.cb.on_call_transfer_status = Some(event::on_call_transfer_status);
        // Fires when PJSIP answers an inbound INVITE itself (screening failure,
        // no free call slot, ...). Without it those rejections never surface —
        // on_incoming_call is not called and no call slot exists to trace.
        ua_cfg.cb.on_rejected_incoming_call = Some(event::on_rejected_incoming_call);

        // Optional User-Agent header. Must outlive the `pjsua_init` call below;
        // PJSIP copies the string into its own pool during init.
        let user_agent_holder = config.user_agent.as_ref().map(|s| PjString::new(s));
        if let Some(ua) = user_agent_holder.as_ref() {
            ua_cfg.user_agent = ua.as_pj_str();
        }

        // Async DNS resolver configuration. When nameservers are
        // provided, pjsua creates a `pj_dns_resolver` during
        // `pjsua_init` and uses it (instead of the platform's
        // synchronous `getaddrinfo`) for all subsequent SIP URI
        // resolution. This eliminates the classic multi-second hang
        // where `pjsua_acc_add` or `pjsua_acc_set_registration`
        // blocks in `getaddrinfo` on an unreachable resolver — the
        // async path fires callbacks from PJLIB's I/O queue without
        // blocking the calling thread.
        //
        // PJSIP's nameserver[] array is fixed at 4 entries. Extras
        // are logged and dropped. The `PjString` holders must
        // outlive the `pjsua_init` call because PJSIP copies the
        // strings into its own pool during init.
        const MAX_NAMESERVERS: usize = 4;
        let nameservers_to_use: Vec<&String> =
            config.nameservers.iter().take(MAX_NAMESERVERS).collect();
        if config.nameservers.len() > MAX_NAMESERVERS {
            log::warn!(
                "pjsua: {} nameserver(s) provided, truncating to first {}",
                config.nameservers.len(),
                MAX_NAMESERVERS
            );
        }
        let nameserver_holders: Vec<PjString> = nameservers_to_use
            .iter()
            .map(|ns| PjString::new(ns))
            .collect();
        for (i, holder) in nameserver_holders.iter().enumerate() {
            ua_cfg.nameserver[i] = holder.as_pj_str();
        }
        ua_cfg.nameserver_count = nameserver_holders.len() as u32;
        if !nameserver_holders.is_empty() {
            info!(
                "pjsua: async DNS resolver enabled with {} nameserver(s): {:?}",
                nameserver_holders.len(),
                nameservers_to_use
            );
        } else {
            debug!("pjsua: no nameservers configured — falling back to synchronous getaddrinfo");
        }

        // --- logging config ---
        let log_cfg = build_logging_config(config.log_level);

        // --- media config ---
        let mut media_cfg: ffi::pjsua_media_config = Default::default();
        unsafe { ffi::pjsua_media_config_default(&mut media_cfg) };
        media_cfg.clock_rate = config.clock_rate;
        // PJSUA defaults VAD on: its adaptive detector can class a steady
        // announcement or tone as silence and stop sending RTP mid-play.
        media_cfg.no_vad = 1;
        // The default (8) resamples every call leg with the large filter,
        // which costs a third of a core on a Cortex-A9. 4 is the small one.
        media_cfg.quality = 4;

        // --- pjsua_init ---
        let status = unsafe { ffi::pjsua_init(&ua_cfg, &log_cfg, &media_cfg) };
        if status != 0 {
            unsafe { ffi::pjsua_destroy() };
            INITIALIZED.store(false, Ordering::SeqCst);
            return Err(make_pj_error(status));
        }
        debug!("pjsua_init OK");

        // --- null audio ---
        if config.null_audio {
            let status = unsafe { ffi::pjsua_set_null_snd_dev() };
            if status != 0 {
                unsafe { ffi::pjsua_destroy() };
                INITIALIZED.store(false, Ordering::SeqCst);
                return Err(make_pj_error(status));
            }
            debug!("null sound device set");
        }

        // --- pjsua_start ---
        let status = unsafe { ffi::pjsua_start() };
        if status != 0 {
            unsafe { ffi::pjsua_destroy() };
            INITIALIZED.store(false, Ordering::SeqCst);
            return Err(make_pj_error(status));
        }
        info!("PJSUA started");

        // Register the SIP trace module now that PJSIP is running.
        event::register_trace_module();
        // Answer check-sync NOTIFYs from the registered server.
        check_sync::register_module();

        let status = unsafe { ffi::pjsua_tls_tracker_install() };
        if status != 0 {
            warn!("TLS connection tracking unavailable: {}", make_pj_error(status));
        }

        Ok((PjsuaApp { _private: () }, rx))
    }

    // ------------------------------------------------------------------
    // Logging
    // ------------------------------------------------------------------

    /// Change PJSIP's log level at runtime.
    ///
    /// PJSIP gates its own output on a level that only `pjsua_init` sets, so
    /// raising the Rust-side filter alone does nothing: the messages are
    /// discarded inside PJSIP long before the callback runs. Without this, a
    /// level change requires restarting the host process.
    ///
    /// The caller's thread must be registered with PJLIB
    /// ([`crate::register_thread`]).
    pub fn set_log_level(&self, level: u32) -> Result<()> {
        let log_cfg = build_logging_config(level);
        let status = unsafe { ffi::pjsua_reconfigure_logging(&log_cfg) };
        check_status(status)?;
        info!("PJSIP log level set to {level}");
        Ok(())
    }

    // ------------------------------------------------------------------
    // SIP Timers
    // ------------------------------------------------------------------

    /// Set the SIP transaction timeout in seconds.
    ///
    /// Adjusts both the T1 retransmission timer and the TD/timeout timer
    /// used for REGISTER and other non-INVITE transactions. Lower values
    /// speed up detection of unreachable servers (e.g., for failover).
    /// RFC 3261 default is 32 seconds (T1=500ms, Timer F = T1*64).
    pub fn set_transaction_timeout(&self, timeout_secs: u32) {
        let t1_ms = (timeout_secs as u64 * 1000 / 64) as u32;
        let td_ms = timeout_secs * 1000;
        info!(
            "Setting SIP transaction timeout: {}s (T1={}ms, TD={}ms)",
            timeout_secs, t1_ms, td_ms
        );
        // Must set both t1 AND td — PJSIP's timeout_timer_val is only
        // updated when td is explicitly provided (not derived from t1).
        unsafe { pjsip_tsx_set_timers(t1_ms, 0, 0, td_ms) };
    }

    // ------------------------------------------------------------------
    // DNS Resolver
    // ------------------------------------------------------------------

    /// Update the PJSIP async DNS resolver's nameserver list at
    /// runtime.
    ///
    /// The resolver object must already exist — it's created by
    /// `pjsua_init` when `pjsua_config.nameserver_count > 0`. If
    /// you start with an empty nameserver list, no resolver is
    /// created and this call is a no-op with a warning. Bootstrap
    /// with something (e.g. Google DNS `8.8.8.8`) at init time if
    /// you want to swap the list out later.
    ///
    /// Accepts up to 4 nameservers (PJSIP's hardcoded limit).
    /// Extras are logged and dropped. Empty list is rejected.
    ///
    /// The caller's thread must be PJLIB-registered. The function
    /// allocates short-lived `pj_str_t` wrappers on the stack and
    /// PJSIP copies the backing strings internally before returning,
    /// so no lifetime concerns for the caller.
    pub fn set_nameservers(&self, servers: &[String]) -> Result<()> {
        if servers.is_empty() {
            warn!("set_nameservers called with empty list — ignoring");
            return Ok(());
        }
        const MAX: usize = 4;
        let take: Vec<&String> = servers.iter().take(MAX).collect();
        if servers.len() > MAX {
            warn!(
                "set_nameservers: {} nameserver(s) provided, truncating to first {}",
                servers.len(),
                MAX
            );
        }

        // PjString holders keep the backing bytes alive for the
        // duration of the FFI call. `pj_dns_resolver_set_ns` copies
        // them internally into the resolver's own pool.
        let holders: Vec<PjString> = take.iter().map(|s| PjString::new(s)).collect();
        let pj_strs: Vec<ffi::pj_str_t> = holders.iter().map(|h| h.as_pj_str()).collect();

        unsafe {
            let endpt = ffi::pjsua_get_pjsip_endpt();
            if endpt.is_null() {
                return Err(PjError::NotInitialized);
            }
            let resolver = pjsip_endpt_get_resolver(endpt);
            if resolver.is_null() {
                warn!(
                    "set_nameservers: no DNS resolver object exists — \
                     pjsua was initialized with an empty nameserver list. \
                     Bootstrap with at least one entry at init time to \
                     enable runtime updates."
                );
                return Ok(());
            }
            let status = pj_dns_resolver_set_ns(
                resolver,
                pj_strs.len() as c_uint,
                pj_strs.as_ptr(),
                ptr::null(),
            );
            if status != 0 {
                return Err(make_pj_error(status));
            }
        }

        info!(
            "PJSIP DNS resolver nameservers updated: {} entries: {:?}",
            pj_strs.len(),
            take
        );
        Ok(())
    }

    // ------------------------------------------------------------------
    // Transport
    // ------------------------------------------------------------------

    /// Create a SIP transport.
    ///
    /// Pass `tls` to configure TLS settings for a TLS transport.
    pub fn create_transport(
        &self,
        transport_type: TransportType,
        bind_addr: Option<&str>,
        port: u16,
        tls: Option<&TlsConfig>,
        qos_dscp: Option<u8>,
    ) -> Result<TransportId> {
        let mut tp_cfg: ffi::pjsua_transport_config = Default::default();
        unsafe { ffi::pjsua_transport_config_default(&mut tp_cfg) };
        tp_cfg.port = port as u32;

        // Apply QoS DSCP if provided
        if let Some(dscp) = qos_dscp {
            tp_cfg.qos_params.flags = 1; // PJ_QOS_PARAM_HAS_DSCP
            tp_cfg.qos_params.dscp_val = dscp;
        }

        // Keep all PjStrings alive for the duration of the FFI call.
        let mut strings: Vec<PjString> = Vec::new();
        // Backing storage for the optional cipher-preference list; PJSIP
        // deep-copies it (`pjsip_tls_setting_copy`) so it only needs to
        // outlive the `pjsua_transport_create` call below.
        let mut ciphers: Vec<ffi::pj_ssl_cipher> = Vec::new();

        if let Some(addr) = bind_addr {
            let bind_str = PjString::new(addr);
            tp_cfg.bound_addr = bind_str.as_pj_str();
            strings.push(bind_str);
        }

        if let Some(tls_cfg) = tls {
            if let Some(ref ca) = tls_cfg.ca_list_file {
                let s = PjString::new(ca);
                tp_cfg.tls_setting.ca_list_file = s.as_pj_str();
                strings.push(s);
            }
            if let Some(ref ca_path) = tls_cfg.ca_list_path {
                let s = PjString::new(ca_path);
                tp_cfg.tls_setting.ca_list_path = s.as_pj_str();
                strings.push(s);
            }
            if let Some(ref cert) = tls_cfg.cert_file {
                let s = PjString::new(cert);
                tp_cfg.tls_setting.cert_file = s.as_pj_str();
                strings.push(s);
            }
            if let Some(ref key) = tls_cfg.privkey_file {
                let s = PjString::new(key);
                tp_cfg.tls_setting.privkey_file = s.as_pj_str();
                strings.push(s);
            }
            if let Some(ref pw) = tls_cfg.password {
                let s = PjString::new(pw);
                tp_cfg.tls_setting.password = s.as_pj_str();
                strings.push(s);
            }
            tp_cfg.tls_setting.verify_server = if tls_cfg.verify_server { 1 } else { 0 };
            tp_cfg.tls_setting.verify_client = if tls_cfg.verify_client { 1 } else { 0 };

            if let Some(level) = tls_cfg.security_level {
                // PJSIP's OpenSSL backend registers pseudo-cipher aliases in
                // `ssl_ciphers[]` at library init: `DEFAULT` (0xFF000000) and
                // `@SECLEVEL=N` (0xFF000001 + N, for N in 0..=5). Pushing them
                // makes `set_cipher_list` build the OpenSSL cipher string
                // "DEFAULT:@SECLEVEL=<level>". Lower levels (e.g. 1) permit the
                // 1024-bit DH groups that level 2 (OpenSSL 3.x default) rejects
                // with "dh key too small"; higher levels demand stronger keys.
                const PJ_SSL_CIPHER_DEFAULT: ffi::pj_ssl_cipher = 0xFF00_0000u32 as ffi::pj_ssl_cipher;
                let level = level.min(5);
                let seclevel_cipher: ffi::pj_ssl_cipher = (0xFF00_0001u32 + level as u32) as ffi::pj_ssl_cipher;
                ciphers.push(PJ_SSL_CIPHER_DEFAULT);
                ciphers.push(seclevel_cipher);
                tp_cfg.tls_setting.ciphers = ciphers.as_mut_ptr();
                tp_cfg.tls_setting.ciphers_num = ciphers.len() as _;
            }
        }

        let mut tp_id: ffi::pjsua_transport_id = -1;
        let status =
            unsafe { ffi::pjsua_transport_create(transport_type.to_pjsip(), &tp_cfg, &mut tp_id) };
        check_status(status)?;
        debug!("transport created: id={tp_id}");
        Ok(TransportId(tp_id))
    }

    /// Close a SIP transport.
    ///
    /// If `force` is false, the transport will be closed gracefully (waiting
    /// for pending transactions). If `force` is true, it is closed immediately.
    pub fn close_transport(&self, id: TransportId, force: bool) -> Result<()> {
        let status = unsafe { ffi::pjsua_transport_close(id.0, if force { 1 } else { 0 }) };
        check_status(status)?;
        debug!("transport closed: id={} force={force}", id.0);
        Ok(())
    }

    /// Shut down every open TLS connection, returning how many there were.
    ///
    /// Closing a TLS listener leaves its connections open; call this after a
    /// TLS credential change so no request reuses one made with the old ones.
    pub fn shutdown_tls_connections(&self) -> u32 {
        let count = unsafe { ffi::pjsua_tls_shutdown_connections() };
        debug!("TLS connections shut down: {count}");
        count
    }

    /// Update a transport's published address (addr_name) in-place.
    ///
    /// After a network change, the UDP transport's socket (bound to 0.0.0.0)
    /// still works, but PJSIP's cached published address is stale.  This
    /// updates the cached address so Contact/Via headers use the new IP.
    /// No socket operations are performed.
    pub fn set_transport_published_address(&self, id: TransportId, addr: &str) -> Result<()> {
        let c_addr = std::ffi::CString::new(addr)
            .map_err(|_| crate::error::PjError::InvalidArg("invalid address string".into()))?;
        let status = unsafe { ffi::pjsua_transport_set_published_address(id.0, c_addr.as_ptr()) };
        check_status(status)?;
        info!("transport {} published address set to {addr}", id.0);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Account management
    // ------------------------------------------------------------------

    /// Register a SIP account and return its ID.
    pub fn add_account(&self, config: &AccountConfig) -> Result<AccountId> {
        let mut acc_cfg: ffi::pjsua_acc_config = Default::default();
        unsafe { ffi::pjsua_acc_config_default(&mut acc_cfg) };
        let _strings = populate_acc_cfg(&mut acc_cfg, config);

        let mut acc_id: ffi::pjsua_acc_id = -1;
        let status = unsafe { ffi::pjsua_acc_add(&acc_cfg, 0, &mut acc_id) };
        check_status(status)?;
        debug!("account added: id={acc_id} name={}", config.name);
        Ok(AccountId(acc_id))
    }

    /// Modify an existing SIP account's configuration.
    pub fn modify_account(&self, id: AccountId, config: &AccountConfig) -> Result<()> {
        let mut acc_cfg: ffi::pjsua_acc_config = Default::default();
        unsafe { ffi::pjsua_acc_config_default(&mut acc_cfg) };
        let _strings = populate_acc_cfg(&mut acc_cfg, config);

        // Forget the account's check-sync server first, whatever
        // pjsua_acc_modify then does. When the change needs a new
        // registration, pjsua unregisters and destroys the regc at once, and
        // that unregister's result never reaches on_reg_state2 (regc_cb drops
        // results for a replaced regc), so the old server's record would stay
        // valid until the new REGISTER's outcome, or for good if that REGISTER
        // fails to start. Deliberately unconditional, not "only when pjsua
        // re-registers": guessing that wrong keeps the old server trusted.
        // Cost, accepted: a change that does not re-register leaves the
        // account refusing check-sync until its next registration refresh.
        check_sync::forget_account(id);
        let status = unsafe { ffi::pjsua_acc_modify(id.0, &acc_cfg) };
        check_status(status)?;
        info!("account modified: id={} name={}", id.0, config.name);
        Ok(())
    }

    /// Enable or disable SIP registration for an account.
    ///
    /// Pass `true` to trigger (re-)registration, `false` to unregister and
    /// stop automatic re-registration. Used during transport rebind to pause
    /// REGISTER traffic while transports are being swapped.
    pub fn set_registration(&self, id: AccountId, register: bool) -> Result<()> {
        // Guard against a registration request racing an account delete. The
        // pjsip worker drains SetRegistration commands off a queue and the
        // retry tick can enqueue more, so an account may be removed
        // (pjsua_acc_del) between a command being enqueued and run. PJSIP's
        // pjsua_acc_set_registration opens with a hard `pj_assert(... .valid)`,
        // and our release build keeps PJSIP asserts compiled in, so calling it
        // for a since-deleted account aborts the whole daemon (SIGABRT) rather
        // than returning an error. pjsua_acc_is_valid is the safe, non-asserting
        // check; if the slot is gone there is nothing to (un)register.
        if unsafe { ffi::pjsua_acc_is_valid(id.0) } == 0 {
            debug!("set_registration: account {} no longer valid — skipping", id.0);
            return Ok(());
        }
        // Forget the account's check-sync server first, in both directions.
        // pjsua_acc_set_registration cancels PJSIP's auto re-registration
        // timer before anything else, and a REGISTER or unregister whose send
        // fails at once may never reach on_reg_state2 (sip_reg.c: "On failure,
        // regc_tsx_callback() may not be called"), so the old record could
        // outlive a registration that is no longer refreshed. Deliberately
        // unconditional. Cost, accepted: check-sync is refused until the new
        // REGISTER's outcome records the server again.
        check_sync::forget_account(id);
        let renew: ffi::pj_bool_t = if register { 1 } else { 0 };
        let status = unsafe { ffi::pjsua_acc_set_registration(id.0, renew) };
        check_status(status)?;
        debug!("account {} registration set to {register}", id.0);
        Ok(())
    }

    /// Unregister and delete a SIP account.
    pub fn remove_account(&self, id: AccountId) -> Result<()> {
        // Already gone (e.g. a double-remove or a slot reclaimed under churn).
        // pjsua_acc_set_registration / pjsua_acc_del assert on an invalid slot,
        // so bail out before touching PJSIP for a non-existent account.
        if unsafe { ffi::pjsua_acc_is_valid(id.0) } == 0 {
            debug!("remove_account: account {} already invalid — nothing to do", id.0);
            return Ok(());
        }
        // pjsua_acc_del() unregisters on its own (pjsua_acc.c: it calls
        // pjsua_acc_set_registration(acc_id, PJ_FALSE) before destroying the
        // regc). Unregistering here first put a REGISTER transaction in flight,
        // so that internal call hit PJSIP_EBUSY and PJSIP logged an error for
        // every probe account teardown.
        let status = unsafe { ffi::pjsua_acc_del(id.0) };
        // Forget its server even if the delete reported an error: a
        // check-sync must never be accepted for an account in doubt.
        check_sync::forget_account(id);
        check_status(status)?;
        info!("account removed: id={}", id.0);
        Ok(())
    }

    /// Delete an account without unregistering it.
    ///
    /// For an address change: the old Contact is unreachable, and an
    /// un-REGISTER sent from the new address can reach a registrar that
    /// rewrites Contact from the source address after the account's new
    /// REGISTER, deleting the new binding. The old binding is left to be
    /// replaced or to expire, as pjsua's own IP-change handling does by
    /// default (PJSUA_CONTACT_REWRITE_NO_UNREG).
    pub fn remove_account_without_unregister(&self, id: AccountId) -> Result<()> {
        if unsafe { ffi::pjsua_acc_is_valid(id.0) } == 0 {
            return self.remove_account(id);
        }
        let pool = unsafe { ffi::pjsua_pool_create(c"acc-drop-reg".as_ptr(), 1024, 1024) };
        let status = if pool.is_null() {
            -1
        } else {
            let mut cfg: ffi::pjsua_acc_config = Default::default();
            let mut status = unsafe { ffi::pjsua_acc_get_config(id.0, pool, &mut cfg) };
            if status == 0 {
                // A cleared reg_uri makes pjsua_acc_modify destroy the
                // registration session; disable_reg_on_modify makes it skip
                // the un-REGISTER it would send first.
                cfg.reg_uri = Default::default();
                cfg.disable_reg_on_modify = 1;
                status = unsafe { ffi::pjsua_acc_modify(id.0, &cfg) };
            }
            unsafe { ffi::pj_pool_release(pool) };
            status
        };
        if status != 0 {
            warn!(
                "account {}: could not drop its registration quietly ({status}); \
                 removing it with an un-REGISTER",
                id.0
            );
        }
        self.remove_account(id)
    }

    /// Retrieve information about an account.
    pub fn get_account_info(&self, id: AccountId) -> Result<AccountInfo> {
        let mut info: ffi::pjsua_acc_info = Default::default();
        let status = unsafe { ffi::pjsua_acc_get_info(id.0, &mut info) };
        check_status(status)?;

        let code = info.status;
        Ok(AccountInfo {
            account_id: AccountId(info.id),
            uri: pj_str_to_string(&info.acc_uri),
            is_registered: (200..300).contains(&code),
            status_code: code,
            status_text: pj_str_to_string(&info.status_text),
        })
    }

    // ------------------------------------------------------------------
    // Call control
    // ------------------------------------------------------------------

    /// Place an outgoing call and return the call ID.
    pub fn make_call(&self, account: AccountId, uri: &str) -> Result<CallId> {
        self.make_call_with_setting(account, uri, &CallSetting::default())
    }

    /// Place an outgoing call with a custom [`CallSetting`].
    ///
    /// Useful for one-off behavior tweaks that don't belong on
    /// [`AccountConfig`] — e.g. `late_offer = true` to send the INVITE
    /// without an SDP body and answer in ACK after the peer offers in
    /// the 200 OK. Helpful when the peer's early SDP behavior trips
    /// PJSUA's auto-cancel path (RingCentral's unreliable 183 with
    /// `m=audio 0 a=inactive`), or `video` to offer a video stream.
    pub fn make_call_with_setting(
        &self,
        account: AccountId,
        uri: &str,
        setting: &CallSetting,
    ) -> Result<CallId> {
        let dst = PjString::new(uri);
        let pj_dst = dst.as_pj_str();
        let mut opt: ffi::pjsua_call_setting = Default::default();
        unsafe { ffi::pjsua_call_setting_default(&mut opt) };
        // PJSIP's call-setting default (since 2.16) offers a T.140 text
        // stream; the extra `m=text` line makes many PSTN carrier SBCs reject
        // the whole INVITE with 488 instead of zeroing the m-line.
        opt.txt_cnt = 0;
        if setting.late_offer {
            // PJSUA_CALL_NO_SDP_OFFER = 8 (per pjsua.h pjsua_call_flag).
            opt.flag |= 8;
        }
        apply_video_setting(&mut opt, setting.video);
        let mut call_id: ffi::pjsua_call_id = -1;
        let status = unsafe {
            ffi::pjsua_call_make_call(
                account.0,
                &pj_dst,
                &opt,
                ptr::null_mut(),
                ptr::null(),
                &mut call_id,
            )
        };
        check_status(status)?;
        debug!(
            "call made (late_offer={}, video={:?}): call_id={call_id} uri={uri}",
            setting.late_offer, setting.video
        );
        Ok(CallId(call_id))
    }

    /// Answer an incoming call with the given SIP status code (e.g. 200).
    ///
    /// The call is answered audio only; see [`Self::answer_call_with_video`].
    pub fn answer_call(&self, call: CallId, code: u32) -> Result<()> {
        self.answer_call_with_video(call, code, None)
    }

    /// Answer an incoming call, accepting one video stream in `video`'s
    /// direction if the offer has one.
    ///
    /// PJSUA fixes a call's media on the first 1xx/2xx answer that carries a
    /// setting and ignores later changes, so use the same `video` for a
    /// provisional answer and the final one.
    pub fn answer_call_with_video(
        &self,
        call: CallId,
        code: u32,
        video: Option<VideoDirection>,
    ) -> Result<()> {
        let mut info: ffi::pjsua_call_info = Default::default();
        check_status(unsafe { ffi::pjsua_call_get_info(call.0, &mut info) })?;

        // An incoming call starts from PJSUA's default setting, which has a
        // video stream when PJSIP is built with video. Pass a setting only
        // when it differs from that.
        let mut opt = info.setting;
        apply_video_setting(&mut opt, video);
        let changed = opt.vid_cnt != info.setting.vid_cnt || opt.flag != info.setting.flag;
        let opt_ptr = if changed {
            &opt as *const _
        } else {
            ptr::null()
        };

        let status =
            unsafe { ffi::pjsua_call_answer2(call.0, opt_ptr, code, ptr::null(), ptr::null()) };
        check_status(status)
    }

    /// Hang up a call with the given SIP status code (e.g. 603 = Decline).
    pub fn hangup_call(&self, call: CallId, code: u32) -> Result<()> {
        let status = unsafe { ffi::pjsua_call_hangup(call.0, code, ptr::null(), ptr::null()) };
        check_status(status)
    }

    /// Place a call on hold.
    pub fn hold_call(&self, call: CallId) -> Result<()> {
        let status = unsafe { ffi::pjsua_call_set_hold(call.0, ptr::null()) };
        check_status(status)
    }

    /// Take a call off hold (re-INVITE with unhold).
    pub fn unhold_call(&self, call: CallId) -> Result<()> {
        self.reinvite_with(call, PJSUA_CALL_UNHOLD)
    }

    /// Re-INVITE with a fresh offer, built from the current codec settings.
    pub fn reinvite_call(&self, call: CallId) -> Result<()> {
        self.reinvite_with(call, 0)
    }

    /// Re-INVITE with the call's own setting plus `flags`.
    /// `pjsua_call_reinvite` would replace the call's flags with `flags`,
    /// dropping the media directions it was set up with.
    fn reinvite_with(&self, call: CallId, flags: u32) -> Result<()> {
        let mut info: ffi::pjsua_call_info = Default::default();
        check_status(unsafe { ffi::pjsua_call_get_info(call.0, &mut info) })?;
        let mut opt = info.setting;
        opt.flag = (opt.flag & PJSUA_CALL_SET_MEDIA_DIR) | flags;
        let status = unsafe { ffi::pjsua_call_reinvite2(call.0, &opt, ptr::null()) };
        check_status(status)
    }

    /// Hang up all active calls.
    pub fn hangup_all(&self) -> Result<()> {
        unsafe { ffi::pjsua_call_hangup_all() };
        Ok(())
    }

    /// Transfer (REFER) a call to the given destination URI.
    pub fn transfer_call(&self, call: CallId, destination: &str) -> Result<()> {
        let dest = PjString::new(destination);
        let pj_dest = dest.as_pj_str();
        let status = unsafe { ffi::pjsua_call_xfer(call.0, &pj_dest, ptr::null()) };
        check_status(status)?;
        debug!("call transferred: call_id={} dest={destination}", call.0);
        Ok(())
    }

    /// Get the number of active calls.
    #[must_use]
    pub fn get_call_count(&self) -> u32 {
        unsafe { ffi::pjsua_call_get_count() }
    }

    /// Retrieve information about a call.
    pub fn get_call_info(&self, call: CallId) -> Result<CallInfo> {
        let mut info: ffi::pjsua_call_info = Default::default();
        let status = unsafe { ffi::pjsua_call_get_info(call.0, &mut info) };
        check_status(status)?;

        Ok(CallInfo {
            call_id: CallId(info.id),
            account_id: AccountId(info.acc_id),
            remote_uri: pj_str_to_string(&info.remote_info),
            state: CallState::from_pjsip(info.state),
            media_status: MediaStatus::from_pjsip(info.media_status),
            conf_port: ConfPort(info.conf_slot),
            connect_duration_ms: (info.connect_duration.sec as u64) * 1000
                + (info.connect_duration.msec as u64),
            total_duration_ms: (info.total_duration.sec as u64) * 1000
                + (info.total_duration.msec as u64),
            last_status_code: info.last_status,
            sip_call_id: pj_str_to_string(&info.call_id),
        })
    }

    // ------------------------------------------------------------------
    // Media / Conference bridge
    // ------------------------------------------------------------------

    /// Set the null (no-op) sound device. Useful for headless operation.
    pub fn set_null_sound_device(&self) -> Result<()> {
        let status = unsafe { ffi::pjsua_set_null_snd_dev() };
        check_status(status)
    }

    /// Connect a conference bridge source port to a sink port.
    pub fn conf_connect(&self, source: ConfPort, sink: ConfPort) -> Result<()> {
        let status = unsafe { ffi::pjsua_conf_connect(source.0, sink.0) };
        check_status(status)
    }

    /// Disconnect a conference bridge source port from a sink port.
    pub fn conf_disconnect(&self, source: ConfPort, sink: ConfPort) -> Result<()> {
        let status = unsafe { ffi::pjsua_conf_disconnect(source.0, sink.0) };
        check_status(status)
    }

    /// Adjust the transmit (TX) level of a conference port.
    ///
    /// `level` is a linear factor: 1.0 = no change, 0.0 = mute, 2.0 = double.
    pub fn conf_adjust_tx_level(&self, port: ConfPort, level: f32) -> Result<()> {
        let status = unsafe { ffi::pjsua_conf_adjust_tx_level(port.0, level) };
        check_status(status)
    }

    /// Adjust the receive (RX) level of a conference port.
    ///
    /// `level` is a linear factor: 1.0 = no change, 0.0 = mute, 2.0 = double.
    pub fn conf_adjust_rx_level(&self, port: ConfPort, level: f32) -> Result<()> {
        let status = unsafe { ffi::pjsua_conf_adjust_rx_level(port.0, level) };
        check_status(status)
    }

    /// Get the signal level of a conference port.
    ///
    /// Returns `(tx_level, rx_level)` as unsigned integer values (0-255).
    pub fn conf_get_signal_level(&self, port: ConfPort) -> Result<(u32, u32)> {
        let mut tx: u32 = 0;
        let mut rx: u32 = 0;
        let status = unsafe { ffi::pjsua_conf_get_signal_level(port.0, &mut tx, &mut rx) };
        check_status(status)?;
        Ok((tx, rx))
    }

    // ------------------------------------------------------------------
    // Conference bridge port management
    // ------------------------------------------------------------------

    /// Add a media port to the conference bridge and return its port ID
    /// and the pool allocated for the port.
    ///
    /// The caller **must** release the returned pool (via `pj_pool_release`)
    /// after calling `conf_remove_port`. Failing to do so leaks memory.
    /// [`CustomPort`](crate::CustomPort) and [`ToneGenerator`](crate::ToneGenerator) handle this automatically.
    ///
    /// # Safety
    /// The caller must ensure the `pjmedia_port` pointer is valid and remains
    /// alive for as long as it is registered with the conference bridge.
    pub unsafe fn conf_add_port(
        &self,
        port: *mut ffi::pjmedia_port,
    ) -> Result<(ConfPort, *mut ffi::pj_pool_t)> {
        let pool = unsafe { ffi::pjsua_pool_create(c"conf-port".as_ptr(), 512, 512) };
        if pool.is_null() {
            return Err(PjError::Pjsip {
                status: -1,
                message: "Failed to create pool for conf_add_port".into(),
            });
        }
        let mut port_id: ffi::pjsua_conf_port_id = -1;
        let status = unsafe { ffi::pjsua_conf_add_port(pool, port, &mut port_id) };
        if status != 0 {
            unsafe { ffi::pj_pool_release(pool) };
            return Err(make_pj_error(status));
        }
        debug!("conference port added: id={port_id}");
        Ok((ConfPort(port_id), pool))
    }

    /// Remove a port from the conference bridge.
    pub fn conf_remove_port(&self, port: ConfPort) -> Result<()> {
        let status = unsafe { ffi::pjsua_conf_remove_port(port.0) };
        check_status(status)?;
        debug!("conference port removed: id={}", port.0);
        Ok(())
    }

    /// Get information about a conference bridge port.
    pub fn conf_get_port_info(&self, port: ConfPort) -> Result<ConfPortInfo> {
        let mut info: ffi::pjsua_conf_port_info = Default::default();
        let status = unsafe { ffi::pjsua_conf_get_port_info(port.0, &mut info) };
        check_status(status)?;

        let listeners = (0..info.listener_cnt as usize)
            .map(|i| ConfPort(info.listeners[i]))
            .collect();

        Ok(ConfPortInfo {
            port: ConfPort(info.slot_id),
            name: pj_str_to_string(&info.name),
            clock_rate: info.clock_rate,
            channel_count: info.channel_count,
            samples_per_frame: info.samples_per_frame,
            bits_per_sample: info.bits_per_sample,
            tx_level_adj: info.tx_level_adj,
            rx_level_adj: info.rx_level_adj,
            listeners,
        })
    }

    /// List all active conference bridge port IDs.
    pub fn conf_enum_ports(&self) -> Result<Vec<ConfPort>> {
        let mut ids = [0i32; 254];
        let mut count = ids.len() as u32;
        let status = unsafe { ffi::pjsua_enum_conf_ports(ids.as_mut_ptr(), &mut count) };
        check_status(status)?;
        Ok(ids[..count as usize]
            .iter()
            .map(|&id| ConfPort(id))
            .collect())
    }

    // ------------------------------------------------------------------
    // Sound device management
    // ------------------------------------------------------------------

    /// Disconnect the conference bridge from the hardware sound device.
    pub fn set_no_sound_device(&self) -> Result<()> {
        let port = unsafe { ffi::pjsua_set_no_snd_dev() };
        if port.is_null() {
            return Err(PjError::Pjsip {
                status: -1,
                message: "pjsua_set_no_snd_dev returned null".into(),
            });
        }
        debug!("sound device disconnected from conference bridge");
        Ok(())
    }

    /// Connect conference bridge to specific sound device IDs (-1 for default).
    pub fn set_sound_device(&self, capture_dev: i32, playback_dev: i32) -> Result<()> {
        let status = unsafe { ffi::pjsua_set_snd_dev(capture_dev, playback_dev) };
        check_status(status)
    }

    /// Get current sound device IDs (capture, playback).
    pub fn get_sound_device(&self) -> Result<(i32, i32)> {
        let mut capture: i32 = -1;
        let mut playback: i32 = -1;
        let status = unsafe { ffi::pjsua_get_snd_dev(&mut capture, &mut playback) };
        check_status(status)?;
        Ok((capture, playback))
    }

    /// Create a WAV file player.
    ///
    /// If `no_loop` is true, the file plays once and then the port goes
    /// silent.
    pub fn create_player(&self, path: &str, no_loop: bool) -> Result<PlayerId> {
        let filename = PjString::new(path);
        let pj_filename = filename.as_pj_str();
        // PJMEDIA_FILE_NO_LOOP = 0x01
        let options: u32 = if no_loop { 0x01 } else { 0 };
        let mut player_id: ffi::pjsua_player_id = -1;
        let status = unsafe { ffi::pjsua_player_create(&pj_filename, options, &mut player_id) };
        check_status(status)?;
        debug!("player created: id={player_id} path={path}");
        Ok(PlayerId(player_id))
    }

    /// Destroy a WAV file player.
    pub fn destroy_player(&self, id: PlayerId) -> Result<()> {
        let status = unsafe { ffi::pjsua_player_destroy(id.0) };
        check_status(status)
    }

    /// Get the conference bridge port number of a player.
    pub fn player_conf_port(&self, id: PlayerId) -> Result<ConfPort> {
        let port = unsafe { ffi::pjsua_player_get_conf_port(id.0) };
        if port < 0 {
            return Err(PjError::NotFound(format!("player {}", id.0)));
        }
        Ok(ConfPort(port))
    }

    /// Get the underlying media port of a player.
    ///
    /// # Safety
    /// The returned pointer is only valid while the player exists.
    /// The caller must not destroy the player while holding this pointer.
    pub fn player_get_port(&self, id: PlayerId) -> Result<*mut ffi::pjmedia_port> {
        let mut port: *mut ffi::pjmedia_port = std::ptr::null_mut();
        let status = unsafe { ffi::pjsua_player_get_port(id.0, &mut port) };
        check_status(status)?;
        Ok(port)
    }

    /// Register an EOF callback for a WAV file player.
    ///
    /// When the player reaches end-of-file, it sends the `PlayerId` through
    /// the provided channel. Only one callback per player — subsequent calls
    /// replace the previous callback.
    ///
    /// The callback fires from PJSIP's media thread, so we use
    /// `std::sync::mpsc` (not tokio) for the channel to avoid needing a
    /// tokio runtime context in the callback.
    ///
    /// # Safety
    /// The `tx` sender is leaked (boxed) so it lives as long as the player.
    /// It is cleaned up when the player is destroyed or when a new callback
    /// replaces it (via PJSIP internally).
    pub fn register_player_eof_callback(
        &self,
        id: PlayerId,
        tx: std::sync::mpsc::Sender<PlayerId>,
    ) -> Result<()> {
        let port = self.player_get_port(id)?;

        // Box the sender + player ID so they survive the callback
        let user_data = Box::new((tx, id));
        let user_data_ptr = Box::into_raw(user_data) as *mut std::ffi::c_void;

        unsafe {
            ffi::pjmedia_wav_player_set_eof_cb2(port, user_data_ptr, Some(player_eof_trampoline));
        }
        debug!("EOF callback registered for player {}", id.0);
        Ok(())
    }

    /// Create a WAV file recorder.
    pub fn create_recorder(&self, path: &str) -> Result<RecorderId> {
        let filename = PjString::new(path);
        let pj_filename = filename.as_pj_str();
        let mut rec_id: ffi::pjsua_recorder_id = -1;
        let status = unsafe {
            ffi::pjsua_recorder_create(
                &pj_filename,
                0, // enc_type: default
                ptr::null_mut(),
                0, // max_size: unlimited
                0, // options
                &mut rec_id,
            )
        };
        check_status(status)?;
        debug!("recorder created: id={rec_id} path={path}");
        Ok(RecorderId(rec_id))
    }

    /// Destroy a WAV file recorder.
    pub fn destroy_recorder(&self, id: RecorderId) -> Result<()> {
        let status = unsafe { ffi::pjsua_recorder_destroy(id.0) };
        check_status(status)
    }

    /// Get the conference bridge port number of a recorder.
    pub fn recorder_conf_port(&self, id: RecorderId) -> Result<ConfPort> {
        let port = unsafe { ffi::pjsua_recorder_get_conf_port(id.0) };
        if port < 0 {
            return Err(PjError::NotFound(format!("recorder {}", id.0)));
        }
        Ok(ConfPort(port))
    }

    // ------------------------------------------------------------------
    // DTMF
    // ------------------------------------------------------------------

    /// Send DTMF digits on a call.
    ///
    /// Uses `pjsua_call_dial_dtmf` for RFC 2833 and
    /// `pjsua_call_send_dtmf_param` for SIP-INFO.
    pub fn send_dtmf(&self, call: CallId, digits: &str, method: DtmfMethod) -> Result<()> {
        let digits_str = PjString::new(digits);
        let pj_digits = digits_str.as_pj_str();

        match method {
            DtmfMethod::Rfc2833 => {
                let status = unsafe { ffi::pjsua_call_dial_dtmf(call.0, &pj_digits) };
                check_status(status)
            }
            DtmfMethod::SipInfo => {
                let mut param: ffi::pjsua_call_send_dtmf_param = Default::default();
                unsafe { ffi::pjsua_call_send_dtmf_param_default(&mut param) };
                param.method = ffi::pjsua_dtmf_method_PJSUA_DTMF_METHOD_SIP_INFO;
                param.digits = pj_digits;
                let status = unsafe { ffi::pjsua_call_send_dtmf(call.0, &param) };
                check_status(status)
            }
        }
    }

    // ------------------------------------------------------------------
    // Codec
    // ------------------------------------------------------------------

    /// Verify that a string is a valid SIP URL.
    ///
    /// Returns `Ok(())` if valid, `Err(PjError::InvalidArg)` otherwise.
    pub fn verify_sip_url(&self, url: &str) -> Result<()> {
        let c_url = std::ffi::CString::new(url)
            .map_err(|_| PjError::InvalidArg("URL contains null byte".into()))?;
        let status = unsafe { ffi::pjsua_verify_sip_url(c_url.as_ptr()) };
        if status != 0 {
            return Err(PjError::InvalidArg(format!("invalid SIP URL: {url}")));
        }
        Ok(())
    }

    /// Check if the sound device is currently active.
    #[must_use]
    pub fn is_sound_active(&self) -> bool {
        unsafe { ffi::pjsua_snd_is_active() != 0 }
    }

    /// Stop PJSUA worker threads.
    ///
    /// This stops background threads that deliver callbacks, useful for
    /// ensuring no callbacks fire during teardown. Called automatically
    /// during `Drop`.
    pub fn stop_worker_threads(&self) {
        unsafe { ffi::pjsua_stop_worker_threads() };
    }

    /// Set the priority of a codec (0 = disabled, 255 = highest).
    pub fn set_codec_priority(&self, codec: &str, priority: u8) -> Result<()> {
        let codec_str = PjString::new(codec);
        let pj_codec = codec_str.as_pj_str();
        let status = unsafe { ffi::pjsua_codec_set_priority(&pj_codec, priority) };
        check_status(status)
    }

    /// Enumerate every audio codec PJSIP currently has registered, with its
    /// internal codec-id string and current priority. Use this at startup
    /// to confirm that `set_codec_priority` calls actually landed on the
    /// intended codecs — the function matches by prefix and silently
    /// ignores mismatches.
    pub fn enum_codecs(&self) -> Result<Vec<(String, u8)>> {
        const MAX_CODECS: usize = 32;
        let mut infos: [ffi::pjsua_codec_info; MAX_CODECS] = unsafe { std::mem::zeroed() };
        let mut count = MAX_CODECS as std::os::raw::c_uint;
        let status = unsafe { ffi::pjsua_enum_codecs(infos.as_mut_ptr(), &mut count) };
        check_status(status)?;

        let mut out = Vec::with_capacity(count as usize);
        for info in infos.iter().take(count as usize) {
            // codec_id is a pj_str_t (ptr + slen). Build a Rust String.
            let id = if info.codec_id.ptr.is_null() || info.codec_id.slen <= 0 {
                String::new()
            } else {
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        info.codec_id.ptr as *const u8,
                        info.codec_id.slen as usize,
                    )
                };
                String::from_utf8_lossy(bytes).into_owned()
            };
            out.push((id, info.priority));
        }
        Ok(out)
    }
}

/// C trampoline for WAV player EOF callback.
///
/// Called from PJSIP's media thread. Sends the PlayerId through the
/// std::sync::mpsc channel, then frees the user_data.
unsafe extern "C" fn player_eof_trampoline(
    _port: *mut ffi::pjmedia_port,
    usr_data: *mut std::ffi::c_void,
) {
    let data = Box::from_raw(usr_data as *mut (std::sync::mpsc::Sender<PlayerId>, PlayerId));
    let (tx, player_id) = *data;
    // Best-effort send — if receiver is dropped, that's fine
    let _ = tx.send(player_id);
}

/// Build a `pjsua_acc_config` from an `AccountConfig`.
///
/// Returns the config and a `Vec<PjString>` that must be kept alive for the
/// duration of any FFI call that uses the config.
///
/// # String Lifetimes
///
/// PJSUA's `pjsua_acc_add` and `pjsua_acc_modify` **copy** all string data
/// from the config into an internal pool, so the returned `PjString` values
/// only need to survive through the FFI call itself. After the call returns,
/// PJSUA holds its own copies and does not reference the original pointers.
/// Populate a `pjsua_acc_config` in place from an `AccountConfig`.
///
/// The caller must allocate the `acc_cfg` on the stack and call
/// `pjsua_acc_config_default` before this function. This avoids moving the
/// struct after initialisation, which would invalidate self-referential
/// pointers in embedded linked-list headers (`reg_hdr_list`, `sub_hdr_list`).
///
/// Returns a `Vec<PjString>` that must be kept alive for the duration of any
/// FFI call that uses the config.
fn populate_acc_cfg(acc_cfg: &mut ffi::pjsua_acc_config, config: &AccountConfig) -> Vec<PjString> {
    let mut strings = Vec::new();

    let uri_str = PjString::new(&config.sip_uri());
    acc_cfg.id = uri_str.as_pj_str();
    strings.push(uri_str);

    let reg_str = PjString::new(&config.registrar_uri());
    acc_cfg.reg_uri = reg_str.as_pj_str();
    strings.push(reg_str);

    // Credentials
    let realm_val = config.realm.as_deref().unwrap_or("*");
    let realm_str = PjString::new(realm_val);
    let scheme_str = PjString::new("digest");
    let cred_username = config.auth_username.as_deref().unwrap_or(&config.username);
    let username_str = PjString::new(cred_username);
    let password_str = PjString::new(&config.password);

    acc_cfg.cred_count = 1;
    acc_cfg.cred_info[0].realm = realm_str.as_pj_str();
    acc_cfg.cred_info[0].scheme = scheme_str.as_pj_str();
    acc_cfg.cred_info[0].username = username_str.as_pj_str();
    acc_cfg.cred_info[0].data_type = 0; // PJSIP_CRED_DATA_PLAIN_PASSWD
    acc_cfg.cred_info[0].data = password_str.as_pj_str();
    strings.push(realm_str);
    strings.push(scheme_str);
    strings.push(username_str);
    strings.push(password_str);

    // SRTP
    acc_cfg.use_srtp = config.srtp.to_pjsip();
    // SRTP secure-signaling requirement. PJSIP's default is `TlsOrSips`,
    // but its `get_secure_level` doesn't always recognise an outbound-proxy
    // TLS hop as secure; accounts using TLS transport with an outbound
    // proxy URI like `sip:host:port;transport=tls` need `Any`. Otherwise
    // PJSIP silently skips SRTP setup and the offer goes out as plain
    // RTP/AVP, which an SRTP-only peer rejects with `m=audio 0 a=inactive`
    // in its 18x/200 OK SDP.
    if let Some(level) = config.srtp_secure_signaling {
        acc_cfg.srtp_secure_signaling = level.to_pjsip() as i32;
    }

    // Disable PJSIP's NAT header/SDP rewriting. These flags cause PJSIP to
    // learn a "public" address from the registrar's Via received=/rport and
    // mutate the shared transport's published address, which breaks setups
    // with multiple accounts, upstream SBCs/proxies, or peers whose view of
    // our NAT binding differs from the registrar's. The proper fix for
    // private-IP-in-SDP is STUN/ICE or an explicit rtp_cfg.public_addr,
    // not these blunt per-response rewrites.
    acc_cfg.allow_contact_rewrite = 0;
    acc_cfg.allow_via_rewrite = 0;
    acc_cfg.allow_sdp_nat_rewrite = 0;

    // Disable PJSIP's automatic codec-lock re-INVITE/UPDATE. When the SDP
    // answer carries more than one codec, PJSIP otherwise fires an UPDATE
    // shortly after media activates to pin the call to a single codec.
    // That UPDATE destroys and reallocates the call's conference slot,
    // racing against any port (file player, tone generator) that was just
    // connected by `session.conf_port`. The recycled slot then commonly
    // gets reused by a pending "Connected" tonegen, leaving the file
    // player bridged to the wrong port — silent on the wire. Real SIP
    // peers don't switch codec mid-call, so locking offers no practical
    // benefit and the extra round-trip is pure cost.
    acc_cfg.lock_codec = 0;

    // Registration timeout
    if let Some(timeout) = config.reg_timeout {
        acc_cfg.reg_timeout = timeout;
    }

    // Outbound proxy
    if let Some(ref proxy) = config.proxy {
        let proxy_str = PjString::new(proxy);
        acc_cfg.proxy_cnt = 1;
        acc_cfg.proxy[0] = proxy_str.as_pj_str();
        strings.push(proxy_str);
    }

    // Registration retry interval (for auth failures like 401/403)
    // and first retry interval (for transport failures like server unreachable).
    // Both must be set — PJSIP uses reg_first_retry_interval for transport
    // failures and defaults it to 0 (no retry), which causes the device to
    // stay unregistered when the server is temporarily down.
    //
    // reg_retry_random_interval defaults to 10 in PJSIP, which is subtracted
    // from the retry interval. With interval=10 and random=10, the effective
    // retry can become 0 (no retry). Cap the random interval to 25% of the
    // retry interval to prevent this.
    if let Some(interval) = config.reg_retry_interval {
        acc_cfg.reg_retry_interval = interval;
        acc_cfg.reg_first_retry_interval = interval;
        acc_cfg.reg_retry_random_interval = interval / 4;
    }

    // RTP port range (for media transport)
    if let Some(start) = config.rtp_port_start {
        acc_cfg.rtp_cfg.port = start as u32;
        if let Some(range) = config.rtp_port_range {
            acc_cfg.rtp_cfg.port_range = range as u32;
        }
    }

    // Pin account to a specific transport (avoids PJSIP auto-resolution
    // failures for TLS where EUNSUPTRANSPORT can occur).
    if let Some(tp_id) = config.transport_id {
        acc_cfg.transport_id = tp_id;
    }

    // 100rel (PRACK) usage. Default leaves PJSIP's
    // `pjsua_acc_config_default()` setting (NOT_USED) untouched. Setting
    // `Optional` advertises `Supported: 100rel` in outbound INVITEs;
    // some SBCs (RingCentral) then send reliable provisional responses
    // with proper SDP, avoiding PJSUA's auto-cancel on the unreliable
    // `183 ... m=audio 0 a=inactive` they would otherwise emit.
    if let Some(rel) = config.require_100rel {
        acc_cfg.require_100rel = rel.to_pjsip();
    }

    if let Some(devs) = config.video_devices {
        acc_cfg.vid_cap_dev = devs.capture;
        acc_cfg.vid_rend_dev = devs.render;
        acc_cfg.vid_out_auto_transmit = 1;
        acc_cfg.vid_in_auto_show = 0;
    }

    strings
}

/// Set a call's video stream count and direction.
///
/// PJSUA indexes `media_dir` by new audio streams first, then video, so with
/// the single audio stream these calls use, the video direction is entry 1.
fn apply_video_setting(opt: &mut ffi::pjsua_call_setting, video: Option<VideoDirection>) {
    match video {
        None => opt.vid_cnt = 0,
        Some(dir) => {
            opt.vid_cnt = 1;
            opt.flag |= PJSUA_CALL_SET_MEDIA_DIR;
            opt.media_dir[0] = ffi::pjmedia_dir_PJMEDIA_DIR_ENCODING_DECODING;
            opt.media_dir[1] = dir.to_pjmedia();
        }
    }
}

// ---------------------------------------------------------------------------
// Thread registration (process-level, not per-PjsuaApp)
// ---------------------------------------------------------------------------

/// Register the calling thread with PJLIB.
///
/// PJLIB requires every thread that calls pjlib/pjsua functions to be
/// registered. The main thread is registered automatically during
/// `PjsuaApp::new()`, but any additional threads (e.g. tokio tasks
/// scheduled on a different OS thread) must call this before using
/// PJSIP APIs.
///
/// It is safe to call this multiple times — if the thread is already
/// registered, this is a no-op.
///
/// # Safety Note
///
/// The `pj_thread_desc` storage is leaked intentionally — it must remain
/// valid for the thread's lifetime, and Rust threads don't have a
/// convenient destructor hook. The 512-byte allocation is negligible.
pub fn register_thread(name: &str) -> Result<()> {
    unsafe {
        if ffi::pj_thread_is_registered() != 0 {
            return Ok(());
        }
        // Allocate thread descriptor on the heap and leak it — it must
        // remain valid for the lifetime of the thread.
        let desc: Box<ffi::pj_thread_desc> = Box::new(std::mem::zeroed());
        let desc_ptr = Box::into_raw(desc);
        let mut thread_ptr: *mut ffi::pj_thread_t = ptr::null_mut();

        let name_cstr = std::ffi::CString::new(name)
            .unwrap_or_else(|_| std::ffi::CString::new("rust").unwrap());
        let status = ffi::pj_thread_register(
            name_cstr.as_ptr(),
            (*desc_ptr).as_mut_ptr(),
            &mut thread_ptr,
        );
        check_status(status)
    }
}

impl Drop for PjsuaApp {
    fn drop(&mut self) {
        info!("destroying PJSUA");
        // Teardown order matters for safety:
        //
        // 1. Stop worker threads — prevents NEW callbacks from being dispatched.
        // 2. Clear event channel — any in-flight callback that races past step 1
        //    will see None in EVENT_TX and silently drop the event.
        // 3. Destroy PJSUA — tears down all PJSIP state (accounts, calls, etc.).
        // 4. Reset the singleton flag — allows a new PjsuaApp to be created.
        unsafe { ffi::pjsua_stop_worker_threads() };
        event::unregister_trace_module();
        check_sync::unregister_module();
        event::clear_event_sender();
        unsafe { ffi::pjsua_destroy() };
        INITIALIZED.store(false, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pjsua_app_is_debug() {
        fn assert_debug<T: std::fmt::Debug>() {}
        assert_debug::<PjsuaApp>();
    }

    #[test]
    fn pjsua_app_needs_drop() {
        // Verify PjsuaApp implements Drop (RAII cleanup).
        assert!(std::mem::needs_drop::<PjsuaApp>());
    }

    #[test]
    fn recognises_pjsip_message_dumps() {
        // Verbatim shape of `logging_on_tx_msg` / `logging_on_rx_msg` output,
        // after the bridge has stripped PJSIP's leading timestamp.
        let tx = "pjsua_core.c  TX 512 bytes Request msg REGISTER/cseq=1 (tdta0x55f) \
                  to UDP 192.168.10.10:5060:\nREGISTER sip:pbx SIP/2.0\n\n--end msg--";
        let rx = "pjsua_core.c  RX 431 bytes Response msg 401/REGISTER/cseq=1 \
                  from UDP 192.168.10.10:5060:\nSIP/2.0 401 Unauthorized\n\n--end msg--";
        assert!(is_sip_message_dump(tx));
        assert!(is_sip_message_dump(rx));
    }

    #[test]
    fn ordinary_level_four_logs_are_not_message_dumps() {
        // These must stay at `debug!` so Debug keeps PJSIP's diagnostics.
        for line in [
            "pjsua_core.c  TX 512 bytes Request msg REGISTER/cseq=1",
            "sip_transport.c  Transport udp0x55f is being destroyed",
            "pjsua_acc.c  Acc 0: Registration sent",
            "",
        ] {
            assert!(!is_sip_message_dump(line), "misclassified: {line:?}");
        }
    }

    #[test]
    fn logging_config_always_installs_the_rust_bridge() {
        // A reconfigure that dropped `cb` would silently hand PJSIP's output
        // back to its own stdout writer, i.e. out of the journal entirely.
        let cfg = build_logging_config(4);
        assert_eq!(cfg.level, 4);
        // `log_writer` only invokes the callback when level <= console_level.
        assert_eq!(cfg.console_level, 4);
        assert!(cfg.cb.is_some());
    }
}
