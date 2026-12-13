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
        let url = event_url(collection, &event.uid)?;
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
        let (principal, base_calendar) = self.discover_principal().await?;
        debug!(principal, "discovered current-user-principal");
        let schedule_inbox = self.discover_schedule_inbox(&principal).await?;
        debug!(schedule_inbox, "discovered schedule inbox");
        let default_calendar = match base_calendar {
            Some(calendar) => {
                info!(
                    calendar,
                    "the CalDAV URL is a calendar; filing events there"
                );
                calendar
            }
            None => self.discover_default_calendar(&schedule_inbox).await?,
        };
        debug!(default_calendar, "discovered default calendar");
        Ok(Collections {
            default_calendar,
            schedule_inbox,
        })
    }

    /// The current user's principal, and the base URL if it is a calendar
    /// collection (asked in the same PROPFIND). That is the URL the
    /// PROPFIND ended up at, so a calendar behind a redirect is found and
    /// filed into.
    async fn discover_principal(&self) -> Result<(String, Option<String>)> {
        const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<propfind xmlns="DAV:">
  <prop><current-user-principal/><resourcetype/></prop>
</propfind>"#;
        let (mut probed, xml) = self.propfind(&self.base_url, 0, BODY).await?;
        // Keep the configured user on a redirected URL, as on a resolved one.
        let base = Url::parse(&self.base_url)
            .with_context(|| format!("parsing CalDAV base {}", self.base_url))?;
        // Credentials go with every later request, so never to another
        // origin (host, port, or a downgrade to http).
        if probed.origin() != base.origin() {
            anyhow::bail!(
                "CalDAV URL {} redirects to another origin: {probed}",
                self.base_url
            );
        }
        let _ = probed.set_username(base.username());
        let href = extract_first_property_href(&xml, &[("DAV:", "current-user-principal")])
            .ok_or_else(|| missing_property("current-user-principal", probed.as_str(), &xml))?;
        let is_calendar = resourcetype_is_calendar(&xml, &probed)
            .with_context(|| format!("CalDAV PROPFIND on {probed}"))?;
        let principal = self.resolve(probed.as_str(), &href)?;
        Ok((principal, is_calendar.then(|| probed.to_string())))
    }

    async fn discover_schedule_inbox(&self, principal_url: &str) -> Result<String> {
        const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<propfind xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <prop><C:schedule-inbox-URL/></prop>
</propfind>"#;
        let (_, xml) = self.propfind(principal_url, 0, BODY).await?;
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
        let (_, xml) = self.propfind(inbox_url, 0, BODY).await?;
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

    /// Send a PROPFIND and return the URL that answered it (after any
    /// redirects) and the response body. Only 207 Multi-Status (RFC 4918)
    /// counts as success.
    async fn propfind(&self, url: &str, depth: u8, body: &str) -> Result<(Url, String)> {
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
        let answered = response.url().clone();
        let text = response
            .text()
            .await
            .with_context(|| format!("reading PROPFIND {url} body"))?;
        Ok((answered, text))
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

/// `<collection>/<UID>.ics`, appended to the collection URL's path so a
/// query string stays a query string.
fn event_url(collection: &str, uid: &str) -> Result<String> {
    let mut url = Url::parse(collection)
        .with_context(|| format!("parsing CalDAV collection {collection}"))?;
    let sep = if url.path().ends_with('/') { "" } else { "/" };
    let path = format!(
        "{}{sep}{}.ics",
        url.path(),
        utf8_percent_encode(uid, UID_PATH_SEGMENT)
    );
    url.set_path(&path);
    Ok(url.into())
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

/// Whether a PROPFIND response says `url` is a calendar collection: its
/// `<response>` has a successful (2xx) `<propstat>` whose
/// `DAV:resourcetype` names a `CALDAV:calendar`. A 207 can report a
/// property as failed, and can describe other resources, so neither of
/// those counts. A malformed response is an error, not `false`: `false`
/// files events into the user's default calendar instead.
fn resourcetype_is_calendar(xml: &str, url: &Url) -> Result<bool> {
    let mut reader = NsReader::from_str(xml);
    let mut buf = Vec::new();
    // Open DAV: elements by lowercased local name; other namespaces as "".
    let mut open: Vec<String> = Vec::new();
    let mut href = String::new();
    let mut status = String::new();
    let mut calendar_in_propstat = false;
    let mut resourcetype_in_propstat = false;
    let mut calendar_in_response = false;
    let mut seen_root = false;
    let mut matched = false;
    loop {
        match reader.read_resolved_event_into(&mut buf) {
            Err(e) => return Err(anyhow!("unparseable PROPFIND response: {e}")),
            // A response cut short must not read as "not a calendar", which
            // would quietly file into the default calendar.
            Ok((_, XmlEvent::Eof)) if !seen_root || !open.is_empty() => {
                return Err(anyhow!("PROPFIND response ends before it is complete"));
            }
            Ok((_, XmlEvent::Eof)) => return Ok(matched),
            Ok((ns, event @ (XmlEvent::Start(_) | XmlEvent::Empty(_)))) => {
                let (XmlEvent::Start(e) | XmlEvent::Empty(e)) = &event else {
                    unreachable!()
                };
                let local = e.local_name().as_ref().to_ascii_lowercase();
                if open.last().is_some_and(|parent| parent == "resourcetype")
                    && ns_matches(&ns, "urn:ietf:params:xml:ns:caldav")
                    && local == "calendar"
                {
                    calendar_in_propstat = true;
                }
                if ns_matches(&ns, "DAV:")
                    && local == "resourcetype"
                    && open.last().is_some_and(|parent| parent == "prop")
                {
                    resourcetype_in_propstat = true;
                }
                let name = if ns_matches(&ns, "DAV:") {
                    local
                } else {
                    String::new()
                };
                match name.as_str() {
                    "response" => {
                        href.clear();
                        calendar_in_response = false;
                    }
                    "propstat" => {
                        status.clear();
                        calendar_in_propstat = false;
                        resourcetype_in_propstat = false;
                    }
                    _ => {}
                }
                // A self-closing element opens nothing: a `<resourcetype/>`
                // must not take the next element in.
                seen_root = true;
                if matches!(event, XmlEvent::Start(_)) {
                    open.push(name);
                }
            }
            Ok((_, XmlEvent::Text(text))) => match parent_and_child(&open) {
                ("response", "href") => href.push_str(text.as_ref()),
                ("propstat", "status") => status.push_str(text.as_ref()),
                _ => {}
            },
            Ok((_, XmlEvent::CData(text))) => match parent_and_child(&open) {
                ("response", "href") => href.push_str(text.as_ref()),
                ("propstat", "status") => status.push_str(text.as_ref()),
                _ => {}
            },
            Ok((_, XmlEvent::GeneralRef(reference)))
                if parent_and_child(&open) == ("response", "href") =>
            {
                match reference.resolve_char_ref() {
                    Ok(Some(ch)) => href.push(ch),
                    _ => href.push_str(
                        resolve_xml_entity(reference.as_ref())
                            .ok_or_else(|| anyhow!("unknown entity in PROPFIND href"))?,
                    ),
                }
            }
            Ok((_, XmlEvent::End(_))) => match open.pop().as_deref() {
                Some("propstat") => {
                    let ok = status
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|code| code.starts_with('2'));
                    // The server could not say what the resource is: guessing
                    // "not a calendar" would file into the default calendar.
                    if !ok && resourcetype_in_propstat {
                        anyhow::bail!("PROPFIND could not report resourcetype: {}", status.trim());
                    }
                    calendar_in_response |= ok && calendar_in_propstat;
                }
                Some("response") if calendar_in_response && same_resource(url, href.trim()) => {
                    matched = true;
                }
                _ => {}
            },
            _ => {}
        }
        buf.clear();
    }
}

/// The two innermost open elements.
fn parent_and_child(open: &[String]) -> (&str, &str) {
    match open {
        [.., parent, child] => (parent, child),
        _ => ("", ""),
    }
}

/// Whether `href`, resolved against `url`, names the same resource:
/// same origin, same path up to a trailing slash and the escaping of
/// characters that mean the same either way (an escaped `/` stays
/// distinct from a real one),
/// and the same query unless the href leaves the query out.
fn same_resource(url: &Url, href: &str) -> bool {
    if href.is_empty() {
        return false;
    }
    let Ok(resolved) = url.join(href) else {
        return false;
    };
    resolved.origin() == url.origin()
        && normalize_path(resolved.path()) == normalize_path(url.path())
        && (resolved.query().is_none() || resolved.query() == url.query())
}

/// `path` with escaped path characters (RFC 3986 `pchar`: unreserved,
/// sub-delims, `:` and `@`) decoded, other escapes (`%2F`, `%25`, `%3F`,
/// `%23`, non-ASCII) in upper case, and no trailing slash.
fn normalize_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let escape = rest.get(i + 1..i + 3);
        match escape.and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
            Some(byte) if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&byte) => {
                out.push(byte as char);
                rest = &rest[i + 3..];
            }
            Some(_) => {
                out.push('%');
                out.push_str(&escape.unwrap().to_ascii_uppercase());
                rest = &rest[i + 3..];
            }
            None => {
                out.push('%');
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out.trim_end_matches('/').to_string()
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
        // The configured URL redirects to the calendar, keeping its query.
        server.redirect("/old/", "/from-mail/?tenant=me");
        server.serve_as_calendar("/from-mail/");
        let sink = CaldavSink::new(
            format!("{}old/?tenant=me", server.base_url),
            Some("u".into()),
            Some("p".into()),
            test_handle(),
        )
        .unwrap();

        let plain = event("Train", None);
        sink.file(&plain).unwrap();
        // Filed where the redirect led; the filename goes on the path and
        // the query stays the query.
        assert_eq!(
            server.resource("/from-mail/train-1.ics?tenant=me").unwrap(),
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
        let propfinds: Vec<_> = server
            .requests()
            .into_iter()
            .filter(|r| r.starts_with("PROPFIND "))
            .collect();
        assert_eq!(
            propfinds,
            [
                "PROPFIND /old/?tenant=me",
                "PROPFIND /from-mail/?tenant=me",
                "PROPFIND /principal/"
            ],
            "base URL (redirected), then the principal"
        );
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
            )
            .unwrap(),
            "https://cal.example.org/dav/jelmer/calendar/flight-fr1234%40mailsift.ics"
        );
    }

    #[test]
    fn event_url_without_trailing_slash() {
        assert_eq!(
            event_url(
                "https://cal.example.org/dav/jelmer/calendar",
                "flight-fr1234",
            )
            .unwrap(),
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
    <D:href>/calendars/jelmer/mail%73ift/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/><C:calendar/></D:resourcetype></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;
        let url = Url::parse("https://cal.example.org/calendars/jelmer/mailsift").unwrap();
        let is_calendar = |xml: &str| resourcetype_is_calendar(xml, &url);
        assert!(is_calendar(calendar).unwrap());
        let home = calendar.replace("<C:calendar/>", "");
        assert!(!is_calendar(&home).unwrap());
        // A calendar element outside resourcetype doesn't count.
        let elsewhere = home.replace("<D:prop>", "<D:prop><C:calendar/>");
        assert!(!is_calendar(&elsewhere).unwrap());
        // Nor after a self-closing resourcetype, which has no end tag.
        let empty = calendar.replace(
            "<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>",
            "<D:resourcetype/><C:calendar/>",
        );
        assert!(!is_calendar(&empty).unwrap());
        // A propstat that failed to report resourcetype is an error, since
        // "not a calendar" would file elsewhere.
        let failed = calendar.replace("200 OK", "503 Service Unavailable");
        assert!(is_calendar(&failed).is_err());
        // A calendar marker only counts from a successful propstat.
        let elsewhere_failed = home.replace(
            "</D:propstat>",
            "</D:propstat><D:propstat><D:prop><C:calendar/></D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>",
        );
        assert!(!is_calendar(&elsewhere_failed).unwrap());
        // CDATA counts as text.
        let cdata = calendar.replace("HTTP/1.1 200 OK", "<![CDATA[HTTP/1.1 200 OK]]>");
        assert!(is_calendar(&cdata).unwrap());
        // Nor for another resource.
        let other = calendar.replace("mail%73ift", "personal");
        assert!(!is_calendar(&other).unwrap());
        // A broken response is an error, not "not a calendar".
        assert!(is_calendar("<D:multistatus xmlns:D=\"DAV:\"><D:resourcetype></D:x>").is_err());
        // So is one cut off between tags, before or after the response.
        for cut in ["</D:href>", "</D:response>"] {
            let end = calendar.find(cut).unwrap() + cut.len();
            assert!(is_calendar(&calendar[..end]).is_err(), "cut after {cut}");
            assert!(is_calendar(&home[..home.find(cut).unwrap() + cut.len()]).is_err());
        }
    }

    #[test]
    fn same_resource_keeps_distinct_resources_apart() {
        let url = Url::parse("https://cal.example.org/dav/team%2Fbookings/?tenant=me").unwrap();
        assert!(same_resource(&url, "/dav/team%2fbookings"));
        assert!(same_resource(&url, "/dav/te%61m%2Fbookings/?tenant=me"));
        assert!(same_resource(
            &url,
            "https://cal.example.org/dav/team%2Fbookings/"
        ));
        let at = Url::parse("https://cal.example.org/dav/alice@example.com/mailsift/").unwrap();
        assert!(same_resource(&at, "/dav/alice%40example.com/mailsift/"));
        assert!(!same_resource(&url, ""));
        // An escaped slash is not a path separator.
        assert!(!same_resource(&url, "/dav/team/bookings/"));
        // An explicit, different query is another resource.
        assert!(!same_resource(&url, "/dav/team%2Fbookings/?tenant=you"));
        // So is another origin.
        assert!(!same_resource(
            &url,
            "https://other.example.org/dav/team%2Fbookings/"
        ));
        assert!(!same_resource(
            &url,
            "http://cal.example.org/dav/team%2Fbookings/"
        ));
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
