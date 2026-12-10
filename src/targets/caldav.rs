//! CalDAV target for `event` artifacts.
//!
//! On first use the sink does a small PROPFIND dance to discover, for
//! the authenticated user:
//!
//! - the current user principal (`DAV:current-user-principal` on the
//!   base URL),
//! - the schedule inbox URL on the principal
//!   (`CALDAV:schedule-inbox-URL`, RFC 6638),
//! - the default calendar to file plain events into
//!   (`CALDAV:schedule-default-calendar-URL` on the schedule inbox),
//!   unless the base URL is itself a calendar collection, in which case
//!   plain events go there. That lets a config point mailsift at a
//!   calendar of its own instead of the user's default one.
//!
//! Events are then PUT to `<collection>/<UID>.ics`, unless the event
//! already there is a newer take on it (per `DTSTAMP`). The PUT is
//! conditional on the event not having changed since we looked
//! (`If-Match` on its ETag), so another writer, or the user's calendar
//! client, can't slip a newer take in underneath it. iMIP scheduling
//! requests (an enclosing `METHOD:REQUEST`) go to the schedule inbox;
//! everything else goes to the default calendar; that way the user's
//! calendar app sees plain events directly while invitations still flow
//! through the scheduling pipeline.
//!
//! Authentication is delegated to [`super::http_auth`]: we send our
//! preferred scheme preemptively and fall back on a 401 if the server's
//! `WWW-Authenticate` invites another scheme we can offer.
//!
//! Internally the HTTP client is async (`reqwest::Client`). The public
//! `file()` entry point is sync; it blocks on the supplied tokio runtime
//! handle. Use a runtime that the caller already owns (the milter
//! reuses its main runtime; replay / imap-scan build a dedicated one in
//! `main.rs`).

use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use quick_xml::escape::resolve_xml_entity;
use quick_xml::events::Event as XmlEvent;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use reqwest::{Client, Method, StatusCode, Url};
use tokio::runtime::Handle;
use tracing::{debug, info};

use super::http_auth::{self, Auth};
use super::http_client::{build_client, truncate};
use super::sink::log_kept;
use super::{FileOutcome, SingleEvent, event_is_newer};

/// Everything except RFC 3986 "unreserved" characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) gets percent-encoded.
const UID_PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Resolved CalDAV collection URLs for a given user. Filled in lazily on
/// the first `file()` call so startup doesn't pay the discovery cost if
/// the sink is never used.
#[derive(Debug, Clone)]
struct Collections {
    /// The configured URL when it is a calendar, else
    /// `CALDAV:schedule-default-calendar-URL`. Plain VEVENTs land here.
    default_calendar: String,
    /// `CALDAV:schedule-inbox-URL`. iMIP scheduling messages land here.
    schedule_inbox: String,
}

pub struct CaldavSink {
    client: Client,
    runtime: Handle,
    base_url: String,
    auth: Auth,
    collections: OnceLock<Collections>,
}

impl CaldavSink {
    /// Build a sink for the given CalDAV server URL.
    ///
    /// `base_url` is the server root (e.g. `https://cal.example.org/`)
    /// or any URL the server will accept a PROPFIND for
    /// `DAV:current-user-principal` on; most servers honour the
    /// well-known `/.well-known/caldav` redirect from the root, so the
    /// shortest URL that authenticates the user is enough.
    ///
    /// `user` and `password` are optional. With the `gssapi` feature
    /// enabled, omitting them switches to Kerberos-only auth (the
    /// caller is expected to have a ticket in their credential cache).
    /// Without the feature, credentials are required.
    pub fn new(
        base_url: String,
        user: Option<String>,
        password: Option<String>,
        runtime: Handle,
    ) -> Result<Self> {
        if base_url.is_empty() {
            anyhow::bail!("CalDAV base URL must not be empty");
        }
        let auth = http_auth::build_auth(&base_url, user, password, "CalDAV")?;
        let client = build_client("CalDAV")?;
        Ok(Self {
            client,
            runtime,
            base_url,
            auth,
            collections: OnceLock::new(),
        })
    }

    pub fn file(&self, event: &SingleEvent) -> Result<FileOutcome> {
        // The trait boundary is sync; everything below is async. Block
        // on the caller-supplied runtime handle. Safe to call from any
        // thread that isn't itself running an async task on that
        // runtime; the milter pipeline runs on `spawn_blocking`, and
        // replay / imap-scan don't have an ambient runtime, so they
        // pass a dedicated `Runtime::handle()`.
        self.runtime.block_on(self.file_async(event))
    }

    async fn file_async(&self, event: &SingleEvent) -> Result<FileOutcome> {
        let collections = self.ensure_collections().await?;
        let collection = if is_imip_request(event.method.as_deref()) {
            &collections.schedule_inbox
        } else {
            &collections.default_calendar
        };
        let url = event_url(collection, &event.uid);
        for _ in 0..http_auth::MAX_UPDATE_ATTEMPTS {
            // Without a date there is nothing to order by: spare the
            // GET and replace whatever is there.
            let found = match event.dtstamp {
                Some(_) => http_auth::get_if_exists(&self.client, &self.auth, &url).await?,
                None => None,
            };
            if let Some(found) = &found
                && event_is_newer(&found.body, &url, event.dtstamp)
            {
                return Ok(log_kept(url, "event"));
            }
            let response = http_auth::send_with_auth_retry(&self.client, &self.auth, |client| {
                let request = client
                    .put(&url)
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "text/calendar; charset=utf-8",
                    )
                    .body(event.body.clone());
                match event.dtstamp {
                    Some(_) => http_auth::unless_changed(request, found.as_ref()),
                    None => request,
                }
            })
            .await
            .with_context(|| format!("PUT {url}"))?;

            let status = response.status();
            if status == StatusCode::PRECONDITION_FAILED {
                debug!(url, "changed since it was read; starting over");
                continue;
            }
            if !status.is_success() {
                let body = response.text().await.unwrap_or_default();
                return Err(anyhow!(
                    "CalDAV PUT to {url} returned {status}: {}",
                    truncate(&body, 200)
                ));
            }

            return match status {
                StatusCode::CREATED => {
                    info!(target = %url, "event created");
                    Ok(FileOutcome::Created(url))
                }
                _ => {
                    // 200, 204 etc.: existing resource updated.
                    info!(target = %url, %status, "event updated");
                    Ok(FileOutcome::Updated(url))
                }
            };
        }
        Err(anyhow!("{url} kept changing while being updated"))
    }

    async fn ensure_collections(&self) -> Result<&Collections> {
        if let Some(c) = self.collections.get() {
            return Ok(c);
        }
        let resolved = self
            .discover_collections()
            .await
            .context("discovering CalDAV collections")?;
        // Race-tolerant: if another caller got here first, prefer the
        // value that's already there (semantically equivalent; both
        // would have done the same PROPFIND walk).
        let _ = self.collections.set(resolved);
        Ok(self.collections.get().expect("just set above"))
    }

    async fn discover_collections(&self) -> Result<Collections> {
        let (principal, base_is_calendar) = self.discover_principal().await?;
        debug!(principal, "discovered current-user-principal");
        let schedule_inbox = self.discover_schedule_inbox(&principal).await?;
        debug!(schedule_inbox, "discovered schedule inbox");
        let default_calendar = if base_is_calendar {
            info!(calendar = %self.base_url, "the CalDAV URL is a calendar; filing events there");
            self.base_url.clone()
        } else {
            self.discover_default_calendar(&schedule_inbox).await?
        };
        debug!(default_calendar, "discovered default calendar");
        Ok(Collections {
            default_calendar,
            schedule_inbox,
        })
    }

    /// The current user's principal, and whether the base URL is itself a
    /// calendar collection (asked in the same PROPFIND).
    async fn discover_principal(&self) -> Result<(String, bool)> {
        const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<propfind xmlns="DAV:">
  <prop><current-user-principal/><resourcetype/></prop>
</propfind>"#;
        let xml = self.propfind(&self.base_url, 0, BODY).await?;
        let href = extract_first_property_href(&xml, &[("DAV:", "current-user-principal")])
            .ok_or_else(|| missing_property("current-user-principal", &self.base_url, &xml))?;
        let is_calendar = resourcetype_is_calendar(&xml)
            .with_context(|| format!("CalDAV PROPFIND on {}", self.base_url))?;
        Ok((self.resolve(&self.base_url, &href)?, is_calendar))
    }

    async fn discover_schedule_inbox(&self, principal_url: &str) -> Result<String> {
        const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<propfind xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <prop><C:schedule-inbox-URL/></prop>
</propfind>"#;
        let xml = self.propfind(principal_url, 0, BODY).await?;
        let inbox = extract_first_property_href(
            &xml,
            &[("urn:ietf:params:xml:ns:caldav", "schedule-inbox-URL")],
        )
        .ok_or_else(|| missing_property("schedule-inbox-URL", principal_url, &xml))?;
        self.resolve(principal_url, &inbox)
    }

    async fn discover_default_calendar(&self, inbox_url: &str) -> Result<String> {
        const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<propfind xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <prop><C:schedule-default-calendar-URL/></prop>
</propfind>"#;
        let xml = self.propfind(inbox_url, 0, BODY).await?;
        let href = extract_first_property_href(
            &xml,
            &[(
                "urn:ietf:params:xml:ns:caldav",
                "schedule-default-calendar-URL",
            )],
        )
        .ok_or_else(|| missing_property("schedule-default-calendar-URL", inbox_url, &xml))?;
        self.resolve(inbox_url, &href)
    }

    /// Send a PROPFIND and return the response body. Only 207 Multi-Status
    /// (RFC 4918) counts as success.
    async fn propfind(&self, url: &str, depth: u8, body: &str) -> Result<String> {
        let body = body.to_string();
        debug!(url, depth, "PROPFIND");
        let response = http_auth::send_with_auth_retry(&self.client, &self.auth, |client| {
            client
                .request(
                    Method::from_bytes(b"PROPFIND").expect("PROPFIND is valid"),
                    url,
                )
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/xml; charset=utf-8",
                )
                .header("Depth", depth.to_string())
                .body(body.clone())
        })
        .await
        .with_context(|| format!("PROPFIND {url}"))?;

        let status = response.status();
        debug!(url, %status, "PROPFIND response");
        if status != StatusCode::MULTI_STATUS {
            let text = response.text().await.unwrap_or_default();
            anyhow::bail!(
                "CalDAV PROPFIND {url} returned {status}: {}",
                truncate(&text, 200)
            );
        }
        response
            .text()
            .await
            .with_context(|| format!("reading PROPFIND {url} body"))
    }

    /// Resolve a (possibly relative) href against a base URL, preserving
    /// the resulting URL as an absolute string with a trailing slash if
    /// the server didn't include one; CalDAV collections are
    /// path-like so consistent trailing slashes simplify the later PUT
    /// composition.
    fn resolve(&self, base: &str, href: &str) -> Result<String> {
        let base_url = Url::parse(base).with_context(|| format!("parsing CalDAV base {base}"))?;
        let joined = base_url
            .join(href)
            .with_context(|| format!("resolving href {href:?} against {base}"))?;
        Ok(joined.to_string())
    }
}

fn event_url(collection: &str, uid: &str) -> String {
    let sep = if collection.ends_with('/') { "" } else { "/" };
    let encoded = utf8_percent_encode(uid, UID_PATH_SEGMENT);
    format!("{collection}{sep}{encoded}.ics")
}

/// `true` when the enclosing calendar carries `METHOD:REQUEST`, the iMIP
/// scheduling method that belongs in the schedule inbox.
fn is_imip_request(method: Option<&str>) -> bool {
    matches!(method, Some(m) if m.eq_ignore_ascii_case("REQUEST"))
}

/// Build the "no `<prop>` href found" error with the truncated PROPFIND
/// response body attached, so the WARN log line tells the user why
/// discovery failed without needing a debug toggle. The most common
/// causes are a server that returns the property as empty (no value)
/// or a path that doesn't expose that property at all; both are
/// readable directly from the body snippet.
fn missing_property(local_name: &str, url: &str, body: &str) -> anyhow::Error {
    anyhow!(
        "CalDAV PROPFIND on {url} returned no {local_name} href; body: {}",
        truncate(body.trim(), 400)
    )
}

/// Walk a PROPFIND multistatus response and return the first `<href>`
/// found inside any of the requested properties.
///
/// `wanted` is a list of `(namespace, local_name)` pairs; the function
/// returns as soon as it finds an `<href>` inside any of them. We walk
/// the document with `quick_xml` so we tolerate the various capitalisations
/// and prefix choices CalDAV servers use (e.g. `D:href`, `href`,
/// `CAL:schedule-inbox-URL` vs `C:schedule-inbox-URL`).
fn extract_first_property_href(xml: &str, wanted: &[(&str, &str)]) -> Option<String> {
    let mut reader = NsReader::from_str(xml);
    let mut buf = Vec::new();
    let mut prop_depth: u32 = 0;
    let mut in_wanted: bool = false;
    let mut current_href: Option<String> = None;

    loop {
        match reader.read_resolved_event_into(&mut buf) {
            Err(_) => return None,
            Ok((_, XmlEvent::Eof)) => return None,
            Ok((ns, XmlEvent::Start(e))) => {
                let local = e.local_name();
                if !in_wanted
                    && wanted.iter().any(|(wns, wname)| {
                        ns_matches(&ns, wns) && local.as_ref().eq_ignore_ascii_case(wname)
                    })
                {
                    in_wanted = true;
                    prop_depth = 1;
                } else if in_wanted {
                    prop_depth += 1;
                    if ns_matches(&ns, "DAV:") && local.as_ref().eq_ignore_ascii_case("href") {
                        current_href = Some(String::new());
                    }
                }
            }
            Ok((_, XmlEvent::Empty(_))) => {
                // No-op for our purposes; empty elements have no text.
            }
            Ok((_, XmlEvent::Text(text))) => {
                if let Some(href) = current_href.as_mut() {
                    href.push_str(text.as_ref());
                }
            }
            Ok((_, XmlEvent::GeneralRef(reference))) => {
                if let Some(href) = current_href.as_mut() {
                    if let Some(ch) = reference.resolve_char_ref().ok()? {
                        href.push(ch);
                    } else {
                        href.push_str(resolve_xml_entity(reference.as_ref())?);
                    }
                }
            }
            Ok((_, XmlEvent::End(_))) => {
                if let Some(href) = current_href.take()
                    && !href.trim().is_empty()
                {
                    return Some(href.trim().to_string());
                }
                if in_wanted {
                    prop_depth -= 1;
                    if prop_depth == 0 {
                        in_wanted = false;
                    }
                }
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Whether a PROPFIND response's `DAV:resourcetype` names a
/// `CALDAV:calendar`. A malformed response is an error, not `false`:
/// `false` files events into the user's default calendar instead.
fn resourcetype_is_calendar(xml: &str) -> Result<bool> {
    let mut reader = NsReader::from_str(xml);
    let mut buf = Vec::new();
    let mut in_resourcetype = false;
    loop {
        match reader.read_resolved_event_into(&mut buf) {
            Err(e) => return Err(anyhow!("unparseable PROPFIND response: {e}")),
            Ok((_, XmlEvent::Eof)) => return Ok(false),
            // Only a start tag opens resourcetype: a self-closing
            // <resourcetype/> has no end event to close it again.
            Ok((ns, XmlEvent::Start(e)))
                if ns_matches(&ns, "DAV:")
                    && e.local_name().as_ref().eq_ignore_ascii_case("resourcetype") =>
            {
                in_resourcetype = true;
            }
            Ok((ns, XmlEvent::Start(e) | XmlEvent::Empty(e)))
                if in_resourcetype
                    && ns_matches(&ns, "urn:ietf:params:xml:ns:caldav")
                    && e.local_name().as_ref().eq_ignore_ascii_case("calendar") =>
            {
                return Ok(true);
            }
            Ok((ns, XmlEvent::End(e)))
                if ns_matches(&ns, "DAV:")
                    && e.local_name().as_ref().eq_ignore_ascii_case("resourcetype") =>
            {
                in_resourcetype = false;
            }
            _ => {}
        }
        buf.clear();
    }
}

/// `true` when a quick-xml resolved namespace matches `wanted` (URI form
/// like `"DAV:"` or `"urn:ietf:params:xml:ns:caldav"`). Treats
/// [`ResolveResult::Unbound`] as a match for `"DAV:"` only; CalDAV
/// responses commonly omit a default-namespace declaration on `<href>`
/// despite the root carrying `xmlns="DAV:"`, but the local name is
/// still meaningful in the DAV vocabulary.
fn ns_matches(resolved: &ResolveResult<'_>, wanted: &str) -> bool {
    match resolved {
        ResolveResult::Bound(Namespace(ns)) => *ns == wanted,
        ResolveResult::Unbound => wanted == "DAV:",
        ResolveResult::Unknown(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::runtime::Runtime;

    fn test_handle() -> Handle {
        // A 1-thread runtime is enough for the tests; the only call
        // that ever uses it is `event_url`, which doesn't need it.
        // Stash the runtime in a static so it doesn't drop while the
        // handle is in use.
        use std::sync::OnceLock;
        static RT: OnceLock<Runtime> = OnceLock::new();
        RT.get_or_init(|| Runtime::new().unwrap()).handle().clone()
    }

    use crate::targets::fake_dav::FakeDav;
    use crate::targets::split_calendar;

    fn undated_ics(summary: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nBEGIN:VEVENT\r\n\
UID:train-1\r\nDTSTART:20260201T100000Z\r\n\
SUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    fn event(summary: &str, dtstamp: Option<&str>) -> SingleEvent {
        let event = split_calendar(&undated_ics(summary)).unwrap().remove(0);
        match dtstamp {
            Some(dtstamp) => event.with_dtstamp(dtstamp.parse().unwrap()).unwrap(),
            None => event,
        }
    }

    fn sink(server: &FakeDav) -> CaldavSink {
        CaldavSink::new(
            server.base_url.clone(),
            Some("u".into()),
            Some("p".into()),
            test_handle(),
        )
        .unwrap()
    }

    #[test]
    fn calendar_base_url_takes_plain_events_and_inbox_takes_invitations() {
        let server = FakeDav::start();
        server.serve_base_as_calendar();
        let sink = sink(&server);

        let plain = event("Train", None);
        sink.file(&plain).unwrap();
        assert_eq!(
            server.resource("/train-1.ics").unwrap(),
            plain.body.as_bytes()
        );
        assert!(server.resource("/calendar/train-1.ics").is_none());

        let invite = split_calendar(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\nMETHOD:REQUEST\r\n\
BEGIN:VEVENT\r\nUID:meeting-1\r\nDTSTART:20260201T100000Z\r\n\
SUMMARY:Meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        )
        .unwrap()
        .remove(0);
        sink.file(&invite).unwrap();
        assert!(server.resource("/inbox/meeting-1.ics").is_some());

        // One PROPFIND on the base URL answers both questions.
        let propfinds = server
            .requests()
            .into_iter()
            .filter(|r| r.starts_with("PROPFIND "))
            .count();
        assert_eq!(propfinds, 2, "base URL, then the principal");
    }

    #[test]
    fn older_take_does_not_replace_event() {
        let server = FakeDav::start();
        let sink = sink(&server);
        let rebooked = event("Rebooked", Some("2026-01-28T10:00:00Z"));
        let original = event("Original", Some("2026-01-20T10:00:00Z"));

        let first = sink.file(&rebooked).unwrap();
        assert!(matches!(first, FileOutcome::Created(_)));
        let second = sink.file(&original).unwrap();
        assert!(matches!(second, FileOutcome::Kept(_)));
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            rebooked.body.as_bytes()
        );
    }

    #[test]
    fn newer_take_replaces_event() {
        let server = FakeDav::start();
        let sink = sink(&server);
        let original = event("Original", Some("2026-01-20T10:00:00Z"));
        let rebooked = event("Rebooked", Some("2026-01-28T10:00:00Z"));

        sink.file(&original).unwrap();
        let second = sink.file(&rebooked).unwrap();
        assert!(matches!(second, FileOutcome::Updated(_)));
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            rebooked.body.as_bytes()
        );
    }

    /// Another writer files a newer take between our GET and our PUT.
    /// Our PUT must not land on top of it.
    #[test]
    fn newer_take_that_overtakes_us_is_not_overwritten() {
        let server = FakeDav::start();
        let sink = sink(&server);
        sink.file(&event("Original", Some("2026-01-20T10:00:00Z")))
            .unwrap();
        let rebooked = event("Rebooked", Some("2026-01-28T10:00:00Z"));
        server.overtake_after_next_get("/calendar/train-1.ics", rebooked.body.as_bytes());

        let outcome = sink
            .file(&event("Amended", Some("2026-01-25T10:00:00Z")))
            .unwrap();
        assert!(matches!(outcome, FileOutcome::Kept(_)));
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            rebooked.body.as_bytes()
        );
    }

    /// The same, where no event was there when we looked.
    #[test]
    fn newer_take_created_under_us_is_not_overwritten() {
        let server = FakeDav::start();
        let sink = sink(&server);
        let rebooked = event("Rebooked", Some("2026-01-28T10:00:00Z"));
        server.overtake_after_next_get("/calendar/train-1.ics", rebooked.body.as_bytes());

        let outcome = sink
            .file(&event("Amended", Some("2026-01-25T10:00:00Z")))
            .unwrap();
        assert!(matches!(outcome, FileOutcome::Kept(_)));
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            rebooked.body.as_bytes()
        );
    }

    #[test]
    fn event_that_keeps_changing_is_an_error() {
        let server = FakeDav::start();
        let sink = sink(&server);
        let original = event("Original", Some("2026-01-20T10:00:00Z"));
        sink.file(&original).unwrap();
        server.keep_changing("/calendar/train-1.ics");

        let err = sink
            .file(&event("Amended", Some("2026-01-25T10:00:00Z")))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "{}calendar/train-1.ics kept changing while being updated",
                server.base_url
            )
        );
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            original.body.as_bytes()
        );
    }

    /// A lookup that fails must not be taken for "no event there".
    #[test]
    fn failing_lookup_is_an_error_and_nothing_is_put() {
        let server = FakeDav::start();
        let sink = sink(&server);
        server.fail_gets_with("403 Forbidden");

        let err = sink
            .file(&event("Amended", Some("2026-01-25T10:00:00Z")))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "GET {}calendar/train-1.ics returned 403 Forbidden: ",
                server.base_url
            )
        );
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|r| r.starts_with("PUT"))
                .count(),
            0
        );
    }

    /// With nothing to order it by, an undated event replaces what is
    /// there, as every event used to.
    #[test]
    fn undated_event_replaces_a_dated_one() {
        let server = FakeDav::start();
        let sink = sink(&server);
        sink.file(&event("Dated", Some("2026-01-28T10:00:00Z")))
            .unwrap();
        let undated = event("Undated", None);

        let outcome = sink.file(&undated).unwrap();
        assert!(matches!(outcome, FileOutcome::Updated(_)));
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            undated.body.as_bytes()
        );
    }

    #[test]
    fn event_without_dtstamp_on_the_server_is_replaced() {
        let server = FakeDav::start();
        let sink = sink(&server);
        server.put("/calendar/train-1.ics", undated_ics("Legacy").as_bytes());
        let original = event("Original", Some("2026-01-20T10:00:00Z"));

        let outcome = sink.file(&original).unwrap();
        assert!(matches!(outcome, FileOutcome::Updated(_)));
        assert_eq!(
            server.resource("/calendar/train-1.ics").unwrap(),
            original.body.as_bytes()
        );
    }

    #[test]
    fn undated_event_is_put_without_a_lookup() {
        let server = FakeDav::start();
        let sink = sink(&server);
        sink.file(&event("Undated", None)).unwrap();
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|r| !r.starts_with("PROPFIND"))
                .collect::<Vec<_>>(),
            vec!["PUT /calendar/train-1.ics"]
        );
    }

    #[test]
    fn event_url_with_trailing_slash() {
        assert_eq!(
            event_url(
                "https://cal.example.org/dav/jelmer/calendar/",
                "flight-fr1234@mailsift",
            ),
            "https://cal.example.org/dav/jelmer/calendar/flight-fr1234%40mailsift.ics"
        );
    }

    #[test]
    fn event_url_without_trailing_slash() {
        assert_eq!(
            event_url(
                "https://cal.example.org/dav/jelmer/calendar",
                "flight-fr1234",
            ),
            "https://cal.example.org/dav/jelmer/calendar/flight-fr1234.ics"
        );
    }

    #[test]
    fn username_without_password_is_rejected() {
        let result = CaldavSink::new(
            "https://cal.example.org/".into(),
            Some("u".into()),
            None,
            test_handle(),
        );
        let err = match result {
            Ok(_) => panic!("expected error, got Ok"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("without a password"), "{err}");
    }

    #[test]
    #[cfg(not(feature = "gssapi"))]
    fn missing_credentials_without_gssapi_is_rejected() {
        let result = CaldavSink::new("https://cal.example.org/".into(), None, None, test_handle());
        let err = match result {
            Ok(_) => panic!("expected error, got Ok"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("requires a username"), "{err}");
    }

    #[test]
    fn imip_request_detection() {
        assert!(is_imip_request(Some("REQUEST")));
        assert!(is_imip_request(Some("request")));
        assert!(!is_imip_request(Some("PUBLISH")));
        assert!(!is_imip_request(Some("REPLY")));
        assert!(!is_imip_request(Some("CANCEL")));
        assert!(!is_imip_request(None));
    }

    #[test]
    fn extracts_current_user_principal() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/</D:href>
    <D:propstat>
      <D:prop>
        <D:current-user-principal>
          <D:href>/principals/users/jelmer/</D:href>
        </D:current-user-principal>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        let got = extract_first_property_href(xml, &[("DAV:", "current-user-principal")]);
        assert_eq!(got.as_deref(), Some("/principals/users/jelmer/"));
    }

    #[test]
    fn extracts_href_with_xml_references() {
        let xml = r#"<current-user-principal xmlns="DAV:">
            <href> /principal?a=1&amp;b=&#x32; </href>
        </current-user-principal>"#;
        let got = extract_first_property_href(xml, &[("DAV:", "current-user-principal")]);
        assert_eq!(got.as_deref(), Some("/principal?a=1&b=2"));
    }

    #[test]
    fn extracts_calendar_home_set_with_default_namespace() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <response>
    <href>/principals/users/jelmer/</href>
    <propstat>
      <prop>
        <C:calendar-home-set>
          <href>/calendars/jelmer/</href>
        </C:calendar-home-set>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
</multistatus>"#;
        let got = extract_first_property_href(
            xml,
            &[("urn:ietf:params:xml:ns:caldav", "calendar-home-set")],
        );
        assert_eq!(got.as_deref(), Some("/calendars/jelmer/"));
    }

    #[test]
    fn extracts_schedule_inbox_url() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/principals/users/jelmer/</D:href>
    <D:propstat>
      <D:prop>
        <C:schedule-inbox-URL>
          <D:href>/calendars/jelmer/inbox/</D:href>
        </C:schedule-inbox-URL>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        let got = extract_first_property_href(
            xml,
            &[("urn:ietf:params:xml:ns:caldav", "schedule-inbox-URL")],
        );
        assert_eq!(got.as_deref(), Some("/calendars/jelmer/inbox/"));
    }

    #[test]
    fn resourcetype_calendar_is_recognised() {
        let calendar = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/calendars/jelmer/mailsift/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/><C:calendar/></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        assert!(resourcetype_is_calendar(calendar).unwrap());
        let home = calendar.replace("<C:calendar/>", "");
        assert!(!resourcetype_is_calendar(&home).unwrap());
        // A calendar element outside resourcetype doesn't count.
        let elsewhere = home.replace("<D:prop>", "<D:prop><C:calendar/>");
        assert!(!resourcetype_is_calendar(&elsewhere).unwrap());
        // Nor after a self-closing resourcetype, which has no end tag.
        let empty = calendar.replace(
            "<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>",
            "<D:resourcetype/><C:calendar/>",
        );
        assert!(!resourcetype_is_calendar(&empty).unwrap());
        // A broken response is an error, not "not a calendar".
        assert!(
            resourcetype_is_calendar("<D:multistatus xmlns:D=\"DAV:\"><D:resourcetype></D:x>")
                .is_err()
        );
    }

    #[test]
    fn extracts_schedule_default_calendar_url() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:response>
    <D:href>/calendars/jelmer/inbox/</D:href>
    <D:propstat>
      <D:prop>
        <C:schedule-default-calendar-URL>
          <D:href>/calendars/jelmer/personal/</D:href>
        </C:schedule-default-calendar-URL>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        let got = extract_first_property_href(
            xml,
            &[(
                "urn:ietf:params:xml:ns:caldav",
                "schedule-default-calendar-URL",
            )],
        );
        assert_eq!(got.as_deref(), Some("/calendars/jelmer/personal/"));
    }

    #[test]
    fn extracts_current_user_principal_with_generated_prefix() {
        // Real response from a calypso-style server: the namespace is
        // declared with the auto-generated prefix `ns0` rather than the
        // conventional `D`. Earlier prefix-guessing logic missed this.
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<ns0:multistatus xmlns:ns0="DAV:"><ns0:response><ns0:href>/dav/jelmer/inbox/</ns0:href><ns0:propstat><ns0:status>HTTP/1.1 200 OK</ns0:status><ns0:prop><ns0:current-user-principal><ns0:href>/dav/jelmer/</ns0:href></ns0:current-user-principal></ns0:prop></ns0:propstat></ns0:response></ns0:multistatus>"#;
        let got = extract_first_property_href(xml, &[("DAV:", "current-user-principal")]);
        assert_eq!(got.as_deref(), Some("/dav/jelmer/"));
    }

    #[test]
    fn missing_property_returns_none() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/</D:href>
    <D:propstat>
      <D:prop><D:displayname>Home</D:displayname></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        let got = extract_first_property_href(xml, &[("DAV:", "current-user-principal")]);
        assert_eq!(got, None);
    }
}
