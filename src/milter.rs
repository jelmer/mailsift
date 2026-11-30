//! Postfix milter front-end.
//!
//! Listens on a Unix or TCP socket, accumulates each message in memory,
//! and hands it to the extraction pipeline at end-of-message. Always
//! returns `Continue` (accept); extraction is best-effort and must not
//! block mail delivery.

use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use bytes::Bytes;
use indymilter::{Callbacks, EomContext, Status};
use tokio::net::{TcpListener, UnixListener};
use tokio::signal;
use tracing::{debug, info, warn};

use crate::pipeline::{self, OwnedTargets};

#[derive(Clone)]
pub struct MilterConfig {
    pub extractors: Arc<Vec<crate::extractor::Extractor>>,
    /// Maps each envelope recipient to the targets its extracted
    /// artifacts should be routed to. See [`UserRouter`].
    pub router: Arc<UserRouter>,
    pub deadline: Duration,
}

/// Routes a message to the right targets based on its envelope
/// recipients.
///
/// One milter instance can serve many local mailboxes (multi-user
/// mode). Each `[[user]]` entry in the config claims one or more
/// recipient addresses and supplies its own [`OwnedTargets`]; a
/// recipient matching no entry falls back to `default` (the top-level
/// config), which preserves the single-user behaviour.
pub struct UserRouter {
    default: Arc<OwnedTargets>,
    by_recipient: HashMap<String, Arc<OwnedTargets>>,
}

impl UserRouter {
    pub fn new(default: OwnedTargets) -> Self {
        Self {
            default: Arc::new(default),
            by_recipient: HashMap::new(),
        }
    }

    /// Register `targets` for every address in `recipients`. Addresses
    /// are stored lowercased so RCPT TO matching is case-insensitive.
    /// The caller (config validation) has already ruled out one address
    /// being claimed by two entries.
    pub fn add_user(&mut self, recipients: &[String], targets: OwnedTargets) {
        let targets = Arc::new(targets);
        for recipient in recipients {
            self.by_recipient
                .insert(normalise_recipient(recipient), Arc::clone(&targets));
        }
    }

    /// Resolve the set of distinct target destinations for `recipients`.
    ///
    /// Recipients sharing the same target set (including every recipient
    /// that falls through to the default) collapse to a single entry, so
    /// a message is filed once per distinct destination rather than once
    /// per recipient. When `recipients` is empty (the milter never saw a
    /// RCPT, e.g. a direct feed), the default targets are used.
    fn resolve(&self, recipients: &[String]) -> Vec<Arc<OwnedTargets>> {
        if recipients.is_empty() {
            return vec![Arc::clone(&self.default)];
        }
        let mut out: Vec<Arc<OwnedTargets>> = Vec::new();
        for recipient in recipients {
            let targets = self
                .by_recipient
                .get(&normalise_recipient(recipient))
                .unwrap_or(&self.default);
            if !out.iter().any(|existing| Arc::ptr_eq(existing, targets)) {
                out.push(Arc::clone(targets));
            }
        }
        out
    }
}

/// Normalise an envelope recipient for matching: strip surrounding
/// angle brackets Postfix may include (`<user@host>`) and lowercase.
fn normalise_recipient(addr: &str) -> String {
    addr.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_ascii_lowercase()
}

/// Per-connection state. One message is processed at a time per
/// connection, so we just accumulate into a single buffer that gets
/// drained at EOM.
#[derive(Default)]
pub struct MessageState {
    /// Reconstructed RFC822 bytes: headers, then a blank line, then body.
    buf: Vec<u8>,
    /// Have we emitted the header/body separator yet?
    headers_done: bool,
    /// Envelope recipients (RCPT TO) seen for this message, in order.
    /// Used to route the message to per-user targets at EOM.
    recipients: Vec<String>,
}

impl MessageState {
    fn push_header(&mut self, name: &CString, value: &CString) {
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.extend_from_slice(b": ");
        self.buf.extend_from_slice(value.as_bytes());
        self.buf.extend_from_slice(b"\r\n");
    }

    fn finish_headers(&mut self) {
        if !self.headers_done {
            self.buf.extend_from_slice(b"\r\n");
            self.headers_done = true;
        }
    }

    fn push_body(&mut self, chunk: &[u8]) {
        self.finish_headers();
        self.buf.extend_from_slice(chunk);
    }

    fn push_recipient(&mut self, addr: String) {
        self.recipients.push(addr);
    }

    fn take(&mut self) -> (Vec<u8>, Vec<String>) {
        self.finish_headers();
        (
            std::mem::take(&mut self.buf),
            std::mem::take(&mut self.recipients),
        )
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.headers_done = false;
        self.recipients.clear();
    }
}

pub async fn run(socket: &str, config: MilterConfig) -> Result<()> {
    let config = Arc::new(config);

    let callbacks = build_callbacks(Arc::clone(&config));
    let milter_config = Default::default();

    info!(socket = %socket, "milter listening");

    if let Some(path) = socket.strip_prefix("unix:") {
        // Best-effort cleanup of stale socket from a previous run.
        let _ = std::fs::remove_file(path);
        let listener =
            UnixListener::bind(path).with_context(|| format!("binding unix socket {path}"))?;
        indymilter::run(listener, callbacks, milter_config, signal::ctrl_c())
            .await
            .context("milter loop")?;
    } else if let Some(addr) = socket.strip_prefix("tcp:") {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding tcp {addr}"))?;
        indymilter::run(listener, callbacks, milter_config, signal::ctrl_c())
            .await
            .context("milter loop")?;
    } else {
        bail!("socket must be 'unix:<path>' or 'tcp:<host>:<port>', got {socket:?}");
    }

    Ok(())
}

pub fn build_callbacks(config: Arc<MilterConfig>) -> Callbacks<MessageState> {
    // Each stage we want to receive must be registered, otherwise
    // negotiation strips it. We need headers and body; we register stub
    // handlers for HELO/RCPT/DATA so the MTA can go through them
    // without confusion.
    Callbacks::<MessageState>::new()
        .on_connect(|_cx, _hostname, _socket_info| Box::pin(async move { Status::Continue }))
        .on_helo(|_cx, _hostname| Box::pin(async move { Status::Continue }))
        .on_rcpt(|cx, args| {
            Box::pin(async move {
                // args[0] is the RCPT TO address (as `<user@host>`);
                // the rest are ESMTP parameters we don't need. Record
                // it so EOM can route to this recipient's targets.
                if let Some(addr) = args.first().and_then(|a| a.to_str().ok()) {
                    let state = cx.data.get_or_insert_with(MessageState::default);
                    state.push_recipient(addr.to_string());
                }
                Status::Continue
            })
        })
        .on_data(|_cx| Box::pin(async move { Status::Continue }))
        .on_mail(|cx, _args| {
            Box::pin(async move {
                if let Some(state) = cx.data.as_mut() {
                    state.reset();
                }
                Status::Continue
            })
        })
        .on_header(|cx, name, value| {
            Box::pin(async move {
                let state = cx.data.get_or_insert_with(MessageState::default);
                state.push_header(&name, &value);
                Status::Continue
            })
        })
        .on_eoh(|cx| {
            Box::pin(async move {
                let state = cx.data.get_or_insert_with(MessageState::default);
                state.finish_headers();
                Status::Continue
            })
        })
        .on_body(|cx, chunk: Bytes| {
            Box::pin(async move {
                let state = cx.data.get_or_insert_with(MessageState::default);
                state.push_body(&chunk);
                Status::Continue
            })
        })
        .on_eom({
            let config = Arc::clone(&config);
            move |cx| {
                let config = Arc::clone(&config);
                Box::pin(async move { handle_eom(cx, config).await })
            }
        })
        .on_abort(|cx| {
            Box::pin(async move {
                if let Some(state) = cx.data.as_mut() {
                    state.reset();
                }
                Status::Continue
            })
        })
}

async fn handle_eom(cx: &mut EomContext<MessageState>, config: Arc<MilterConfig>) -> Status {
    let (raw, recipients) = match cx.data.as_mut() {
        Some(state) => state.take(),
        None => {
            warn!("EOM with no accumulated message state");
            return Status::Continue;
        }
    };

    // Resolve the recipients to their distinct target destinations.
    // Recipients sharing a target set (and all fall-through-to-default
    // recipients) collapse, so the message is filed once per distinct
    // destination.
    let destinations = config.router.resolve(&recipients);
    debug!(
        recipients = recipients.len(),
        destinations = destinations.len(),
        "routing message"
    );

    let deadline = config.deadline;
    let extractors = Arc::clone(&config.extractors);

    // Off-load to a blocking thread: the pipeline spawns subprocesses and
    // does sync I/O. Cap the whole thing with a hard wall-clock deadline.
    // Milter front-end sees mail before our MTA's DKIM check has run,
    // so we can't enforce `require_dkim` here. Skip the check; extractors
    // that need DKIM only fire in replay / imap-scan / maildir-watch.
    //
    // The deadline covers processing for all destinations together; one
    // budget per message regardless of how many users it fans out to.
    let work = tokio::task::spawn_blocking(move || {
        for targets in &destinations {
            if let Err(e) = pipeline::run(
                &raw,
                "milter",
                &extractors,
                targets.borrowed(),
                pipeline::DkimPolicy::Skip,
                false,
                None,
            ) {
                warn!(error = format!("{e:#}"), "pipeline failed");
            }
        }
    });

    match tokio::time::timeout(deadline, work).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!(error = %e, "pipeline task panicked"),
        Err(_) => warn!(
            deadline_secs = deadline.as_secs(),
            "pipeline deadline exceeded; mail accepted without extraction"
        ),
    }

    Status::Continue
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::Recorder;
    use crate::targets::EventSinkKind;
    use std::path::PathBuf;

    /// Minimal targets pointing events at `dir`; enough to tell one
    /// destination from another by identity.
    fn targets_for(dir: &str) -> OwnedTargets {
        OwnedTargets {
            event_sink: Arc::new(EventSinkKind::LocalDir(PathBuf::from(dir))),
            bills_dir: None,
            parcels_dir: None,
            subscriptions_dir: None,
            reservations_dir: None,
            receipts: None,
            tickets: None,
            firefly: None,
            trackers: None,
            trusted_forwarders: Vec::new(),
            recorder: Recorder::Disabled,
            seen: None,
            message_index: None,
        }
    }

    fn event_dir(t: &OwnedTargets) -> &std::path::Path {
        match &*t.event_sink {
            EventSinkKind::LocalDir(p) => p,
            #[allow(unreachable_patterns)]
            _ => unreachable!("test targets only use LocalDir"),
        }
    }

    #[test]
    fn normalise_strips_brackets_and_lowercases() {
        assert_eq!(
            normalise_recipient("<User@Example.COM>"),
            "user@example.com"
        );
        assert_eq!(normalise_recipient("  bob@host  "), "bob@host");
    }

    #[test]
    fn empty_recipients_route_to_default() {
        let router = UserRouter::new(targets_for("/default"));
        let resolved = router.resolve(&[]);
        assert_eq!(resolved.len(), 1);
        assert_eq!(event_dir(&resolved[0]), std::path::Path::new("/default"));
    }

    #[test]
    fn unmatched_recipient_falls_back_to_default() {
        let router = UserRouter::new(targets_for("/default"));
        let resolved = router.resolve(&["nobody@example.com".to_string()]);
        assert_eq!(resolved.len(), 1);
        assert_eq!(event_dir(&resolved[0]), std::path::Path::new("/default"));
    }

    #[test]
    fn matched_recipient_routes_to_user_targets() {
        let mut router = UserRouter::new(targets_for("/default"));
        router.add_user(&["alice@example.com".to_string()], targets_for("/alice"));
        // Case-insensitive, bracketed form as Postfix sends it.
        let resolved = router.resolve(&["<Alice@Example.com>".to_string()]);
        assert_eq!(resolved.len(), 1);
        assert_eq!(event_dir(&resolved[0]), std::path::Path::new("/alice"));
    }

    #[test]
    fn distinct_users_each_get_their_own_destination() {
        let mut router = UserRouter::new(targets_for("/default"));
        router.add_user(&["alice@example.com".to_string()], targets_for("/alice"));
        router.add_user(&["bob@example.com".to_string()], targets_for("/bob"));
        let resolved = router.resolve(&[
            "alice@example.com".to_string(),
            "bob@example.com".to_string(),
        ]);
        let mut dirs: Vec<_> = resolved.iter().map(|t| event_dir(t).to_owned()).collect();
        dirs.sort();
        assert_eq!(dirs, vec![PathBuf::from("/alice"), PathBuf::from("/bob")]);
    }

    #[test]
    fn recipients_sharing_a_target_set_collapse() {
        let mut router = UserRouter::new(targets_for("/default"));
        // Two addresses claimed by the same entry share one Arc.
        router.add_user(
            &["a@example.com".to_string(), "b@example.com".to_string()],
            targets_for("/shared"),
        );
        let resolved = router.resolve(&["a@example.com".to_string(), "b@example.com".to_string()]);
        assert_eq!(resolved.len(), 1);
        assert_eq!(event_dir(&resolved[0]), std::path::Path::new("/shared"));
    }

    #[test]
    fn multiple_default_recipients_collapse_to_one() {
        let router = UserRouter::new(targets_for("/default"));
        let resolved = router.resolve(&["x@example.com".to_string(), "y@example.com".to_string()]);
        assert_eq!(resolved.len(), 1);
    }

    #[test]
    fn message_state_take_clears_recipients() {
        let mut state = MessageState::default();
        state.push_header(
            &CString::new("From").unwrap(),
            &CString::new("x@example.com").unwrap(),
        );
        state.push_recipient("a@example.com".to_string());
        let (buf, recipients) = state.take();
        assert!(!buf.is_empty());
        assert_eq!(recipients, vec!["a@example.com".to_string()]);
        // take() drained state; a reset-then-take yields nothing.
        state.reset();
        let (buf2, recipients2) = state.take();
        assert!(buf2.is_empty() || buf2 == b"\r\n");
        assert!(recipients2.is_empty());
    }
}
