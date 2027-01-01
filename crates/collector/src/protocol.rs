use fluorite_history::{
    AppId,
    timeline::{Graph, MAX_GRAPH_POINTS, TierStatus, worker::Reader},
};
use std::io;

#[cfg(test)]
use fluorite_ipc::header;
pub use fluorite_ipc::{REQUEST_MAX, RESPONSE_MAX, frame};
const _: () = assert!(RESPONSE_MAX == 24 + MAX_GRAPH_POINTS * 64);
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Status,
    RetentionGet,
    DnsGet,
    DnsSet {
        expected: fluorite_ipc::model::DnsSettings,
        desired: fluorite_ipc::model::DnsSettings,
    },
    RetentionSet {
        expected: i64,
        desired: i64,
    },
    LiveWindow,
    LiveState,
    KnownApps {
        after: String,
    },
    ObservedTraffic,
    ObservedNetwork,
    Apps {
        start: i64,
        end: i64,
        step: i64,
        network: bool,
    },
    Peers {
        app: Option<AppId>,
        network: bool,
    },
    Countries {
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        network: bool,
    },
    PeersDns {
        app: Option<AppId>,
        network: bool,
        details: bool,
        possible: bool,
    },
    Graph {
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
        network: bool,
    },
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid fluorite request")
}
fn selector(kind: u8, bytes: &[u8]) -> io::Result<Option<AppId>> {
    match (kind, bytes) {
        (0, []) => Ok(None),
        (1, []) => Ok(Some(AppId::unknown())),
        (2, bytes) => Ok(Some(
            AppId::verified(std::str::from_utf8(bytes).map_err(|_| invalid())?)
                .map_err(|_| invalid())?,
        )),
        _ => Err(invalid()),
    }
}
pub fn parse(kind: u8, body: &[u8]) -> io::Result<Request> {
    match (kind, body) {
        (1, []) => Ok(Request::Status),
        (7, []) => Ok(Request::RetentionGet),
        (fluorite_ipc::model::DNS_SETTINGS_GET_OP, []) => Ok(Request::DnsGet),
        (fluorite_ipc::model::DNS_SETTINGS_SET_OP, b) if b.len() == 4 => Ok(Request::DnsSet {
            expected: fluorite_ipc::model::DnsSettings::decode(&b[..2])?,
            desired: fluorite_ipc::model::DnsSettings::decode(&b[2..])?,
        }),
        (8, b) if b.len() == 16 => {
            let expected = i64::from_le_bytes(b[..8].try_into().unwrap());
            let desired = i64::from_le_bytes(b[8..].try_into().unwrap());
            if !(3600..=fluorite_history::timeline::YEAR).contains(&expected)
                || !(3600..=fluorite_history::timeline::YEAR).contains(&desired)
            {
                return Err(invalid());
            }
            Ok(Request::RetentionSet { expected, desired })
        }
        (4, []) => Ok(Request::LiveWindow),
        (5, []) => Ok(Request::LiveState),
        (fluorite_ipc::ask::KNOWN_APPS_OP, b) if b.len() <= 1024 => {
            let after = std::str::from_utf8(b).map_err(|_| invalid())?;
            if after.chars().any(char::is_control)
                || (!after.is_empty() && !after.starts_with("app:"))
            {
                return Err(invalid());
            }
            Ok(Request::KnownApps {
                after: after.to_owned(),
            })
        }
        (fluorite_ipc::preview::OP, []) => Ok(Request::ObservedTraffic),
        (fluorite_ipc::preview::NETWORK_OP, []) => Ok(Request::ObservedNetwork),
        (6 | fluorite_ipc::model::APPS_NETWORK_OP, bytes) if bytes.len() == 24 => {
            let mut g = body.to_vec();
            g.push(0);
            match parse(2, &g)? {
                Request::Graph {
                    start,
                    end,
                    step,
                    app: None,
                    ..
                } => Ok(Request::Apps {
                    start,
                    end,
                    step,
                    network: kind == fluorite_ipc::model::APPS_NETWORK_OP,
                }),
                _ => Err(invalid()),
            }
        }
        (
            fluorite_ipc::model::PEERS_DNS_OP
            | fluorite_ipc::model::PEERS_NETWORK_DNS_OP
            | fluorite_ipc::model::PEERS_DNS_NAMES_OP
            | fluorite_ipc::model::PEERS_NETWORK_DNS_NAMES_OP
            | fluorite_ipc::model::PEERS_DNS_POSSIBLE_OP
            | fluorite_ipc::model::PEERS_NETWORK_DNS_POSSIBLE_OP,
            [selector_kind, bytes @ ..],
        ) if body.len() <= REQUEST_MAX => Ok(Request::PeersDns {
            app: selector(*selector_kind, bytes)?,
            network: matches!(
                kind,
                fluorite_ipc::model::PEERS_NETWORK_DNS_OP
                    | fluorite_ipc::model::PEERS_NETWORK_DNS_NAMES_OP
                    | fluorite_ipc::model::PEERS_NETWORK_DNS_POSSIBLE_OP
            ),
            details: matches!(
                kind,
                fluorite_ipc::model::PEERS_DNS_NAMES_OP
                    | fluorite_ipc::model::PEERS_NETWORK_DNS_NAMES_OP
                    | fluorite_ipc::model::PEERS_DNS_POSSIBLE_OP
                    | fluorite_ipc::model::PEERS_NETWORK_DNS_POSSIBLE_OP
            ),
            possible: matches!(
                kind,
                fluorite_ipc::model::PEERS_DNS_POSSIBLE_OP
                    | fluorite_ipc::model::PEERS_NETWORK_DNS_POSSIBLE_OP
            ),
        }),
        (3 | fluorite_ipc::model::PEERS_NETWORK_OP, [selector_kind, bytes @ ..])
            if body.len() <= REQUEST_MAX =>
        {
            Ok(Request::Peers {
                app: selector(*selector_kind, bytes)?,
                network: kind == fluorite_ipc::model::PEERS_NETWORK_OP,
            })
        }
        (
            fluorite_ipc::model::COUNTRIES_OP | fluorite_ipc::model::COUNTRIES_NETWORK_OP,
            [_, ..],
        ) => {
            let network = kind == fluorite_ipc::model::COUNTRIES_NETWORK_OP;
            match parse(
                if network {
                    fluorite_ipc::model::GRAPH_NETWORK_OP
                } else {
                    2
                },
                body,
            )? {
                Request::Graph {
                    start,
                    end,
                    step,
                    app,
                    ..
                } => Ok(Request::Countries {
                    start,
                    end,
                    step,
                    app,
                    network,
                }),
                _ => Err(invalid()),
            }
        }
        (2 | fluorite_ipc::model::GRAPH_NETWORK_OP, [_, ..])
            if (25..=REQUEST_MAX).contains(&body.len()) =>
        {
            let int = |at| i64::from_le_bytes(body[at..at + 8].try_into().unwrap());
            let (start, end, step) = (int(0), int(8), int(16));
            if start < 0
                || end <= start
                || end - start > fluorite_history::timeline::YEAR
                || step <= 0
                || start % step != 0
                || (end - start) % step != 0
                || (end - start) / step > MAX_GRAPH_POINTS as i64
            {
                return Err(invalid());
            }
            let app = selector(body[24], &body[25..])?;
            Ok(Request::Graph {
                start,
                end,
                step,
                app,
                network: kind == fluorite_ipc::model::GRAPH_NETWORK_OP,
            })
        }
        _ => Err(invalid()),
    }
}
fn status_body(tiers: [TierStatus; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    for t in tiers {
        out.extend(t.resolution.to_le_bytes());
        out.extend(t.available_from.to_le_bytes());
        out.extend(t.rows.to_le_bytes());
        out.extend(t.age_evicted_rows.to_le_bytes());
        out.extend(t.capacity_evicted_rows.to_le_bytes());
    }
    out
}
fn graph_body(g: Graph) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + g.points.len() * 64);
    out.extend(g.step.to_le_bytes());
    out.extend(g.source_resolution.to_le_bytes());
    out.extend((g.points.len() as u32).to_le_bytes());
    for p in g.points {
        out.extend(p.start.to_le_bytes());
        for n in [
            p.sent,
            p.received,
            p.events,
            p.peak_sent_per_second,
            p.peak_received_per_second,
            p.observed_seconds,
            p.complete_seconds,
        ] {
            out.extend(n.to_le_bytes());
        }
    }
    out
}
fn app_body(g: fluorite_history::timeline::AppTotals) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(g.source_resolution.to_le_bytes());
    out.extend(g.observed.to_le_bytes());
    out.extend(g.complete.to_le_bytes());
    for x in g.total.into_iter().chain(g.other) {
        out.extend(x.to_le_bytes());
    }
    out.extend((g.rows.len() as u32).to_le_bytes());
    for row in g.rows {
        out.extend((row.key.len() as u16).to_le_bytes());
        out.extend(row.key.as_bytes());
        for x in [row.sent, row.received, row.events] {
            out.extend(x.to_le_bytes());
        }
    }
    out
}
#[derive(Clone, Copy)]
struct NameFormat {
    include: bool,
    details: bool,
    possible: bool,
}
fn peer_body(
    worker: &Reader,
    recent: &crate::destination::Recent,
    app: Option<AppId>,
    network: bool,
    format: NameFormat,
    store: Option<&crate::dns_store::Store>,
) -> io::Result<Vec<u8>> {
    use crate::attribution::Totals;
    let NameFormat {
        include: dns,
        details,
        possible,
    } = format;
    let selected = app
        .as_ref()
        .map(|id| id.as_str().strip_prefix("app:").unwrap_or(id.as_str()));
    let d = recent.detail_scoped(selected, network);
    if d.end <= d.start {
        return Err(invalid());
    }
    let all_apps = selected.is_none();
    let g = worker
        .read_graph_scoped(d.start, d.end, 1, app, network)
        .map_err(|_| invalid())?;
    let mut total = Totals::default();
    let mut observed = 0;
    let mut complete = 0;
    for p in g.points {
        total.merge(Totals {
            sent: p.sent,
            received: p.received,
            events: p.events,
        });
        observed += p.observed_seconds;
        complete += p.complete_seconds;
    }
    // The endpoint window and durable worker must represent the same
    // finalized seconds. A lagging worker never produces implied zero data.
    if observed != (d.end - d.start) as u64 || (all_apps && d.all != total) {
        return Err(invalid());
    }
    let other = Totals {
        sent: total.sent.checked_sub(d.listed.sent).ok_or_else(invalid)?,
        received: total
            .received
            .checked_sub(d.listed.received)
            .ok_or_else(invalid)?,
        events: total
            .events
            .checked_sub(d.listed.events)
            .ok_or_else(invalid)?,
    };
    let mut rows: Vec<_> = d.peers.into_iter().collect();
    rows.sort_unstable_by_key(|(p, t)| {
        (
            std::cmp::Reverse(t.sent.saturating_add(t.received)),
            p.address,
            match p.transport {
                crate::net::Protocol::Tcp => 0,
                crate::net::Protocol::Udp => 1,
            },
        )
    });
    if rows.len() > 2560 {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(84 + rows.len() * 44);
    out.extend(d.start.to_le_bytes());
    out.extend(d.end.to_le_bytes());
    for n in [
        observed,
        complete,
        total.sent,
        total.received,
        total.events,
        other.sent,
        other.received,
        other.events,
    ] {
        out.extend(n.to_le_bytes());
    }
    out.extend((rows.len() as u32).to_le_bytes());
    let budget = RESPONSE_MAX.saturating_sub(84 + rows.len() * 44 + 2);
    let mut names = Vec::new();
    let mut name_count = 0u16;
    let name_cap = if possible { 1024 } else { 512 };
    let names_enabled =
        store.is_none_or(|s| s.enabled() && s.generation() == recent.dns_generation());
    for (i, (p, t)) in rows.into_iter().enumerate() {
        if dns
            && names_enabled
            && name_count < name_cap
            && let Some(evidence) = d.names.get(&p)
        {
            let (mut kind, mut payload) = match evidence {
                crate::dns::Evidence::Name(n) => (1u8, n.as_bytes().to_vec()),
                crate::dns::Evidence::Ambiguous {
                    names: values,
                    more,
                } if details => {
                    let mut data = vec![u8::from(*more), 0];
                    for n in values.iter().flatten() {
                        data[1] += 1;
                        data.extend((n.len() as u16).to_le_bytes());
                        data.extend(n.as_bytes());
                    }
                    (3u8, data)
                }
                crate::dns::Evidence::Ambiguous { .. } => (2u8, Vec::new()),
                crate::dns::Evidence::Unknown => (0u8, Vec::new()),
            };
            if kind == 3 && names.len() + 5 + payload.len() > budget {
                kind = 2;
                payload.clear();
            }
            if kind != 0 && names.len() + 5 + payload.len() <= budget {
                names.extend((i as u16).to_le_bytes());
                names.push(kind);
                names.extend((payload.len() as u16).to_le_bytes());
                names.extend(payload);
                name_count += 1;
            }
        } else if dns
            && possible
            && names_enabled
            && name_count < name_cap
            && let Some(store) = store
        {
            let hints = store.hints(p.address.ip());
            if !hints.is_empty() {
                let mut payload = vec![u8::from(hints.len() == 8), hints.len() as u8];
                for name in hints {
                    payload.extend((name.len() as u16).to_le_bytes());
                    payload.extend(name.as_bytes());
                }
                if names.len() + 5 + payload.len() <= budget {
                    names.extend((i as u16).to_le_bytes());
                    names.push(4);
                    names.extend((payload.len() as u16).to_le_bytes());
                    names.extend(payload);
                    name_count += 1;
                }
            }
        }
        out.push(match p.transport {
            crate::net::Protocol::Tcp => 6,
            crate::net::Protocol::Udp => 17,
        });
        match p.address.ip() {
            std::net::IpAddr::V4(ip) => {
                out.push(4);
                out.extend(ip.octets());
                out.extend([0; 12]);
            }
            std::net::IpAddr::V6(ip) => {
                out.push(6);
                out.extend(ip.octets());
            }
        }
        out.extend(p.address.port().to_le_bytes());
        for n in [t.sent, t.received, t.events] {
            out.extend(n.to_le_bytes());
        }
    }
    if dns {
        out.extend(name_count.to_le_bytes());
        out.extend(names);
    }
    if out.len() > RESPONSE_MAX {
        return Err(invalid());
    }
    Ok(out)
}
fn country_body(t: fluorite_history::timeline::CountryTotals) -> Vec<u8> {
    use fluorite_history::timeline::CountryKey;
    let mut out = Vec::with_capacity(76 + t.rows.len() * 26);
    out.extend(t.source_resolution.to_le_bytes());
    out.extend(t.observed.to_le_bytes());
    out.extend(t.complete.to_le_bytes());
    for n in t.total.into_iter().chain(t.unclassified) {
        out.extend(n.to_le_bytes());
    }
    out.extend((t.rows.len() as u32).to_le_bytes());
    for row in t.rows {
        let key = match row.country {
            CountryKey::Unknown => 0u16,
            CountryKey::Local => 1,
            CountryKey::Loopback => 2,
            CountryKey::Country([a, b]) => 3 + u16::from(a - b'A') * 26 + u16::from(b - b'A'),
        };
        out.extend(key.to_le_bytes());
        for n in [row.sent, row.received, row.events] {
            out.extend(n.to_le_bytes());
        }
    }
    out
}
// Read-only, no SQL, files, executable launch, policy or firewall actions.
// The sole worker owns the connection. Errors deliberately contain no paths.
pub fn dispatch(
    worker: &Reader,
    recent: Option<&crate::destination::Recent>,
    last_end: Option<i64>,
    unavailable: bool,
    req: Request,
) -> io::Result<Vec<u8>> {
    dispatch_with_dns(worker, recent, last_end, unavailable, req, None)
}
pub(crate) fn dispatch_with_dns(
    worker: &Reader,
    recent: Option<&crate::destination::Recent>,
    last_end: Option<i64>,
    unavailable: bool,
    req: Request,
    store: Option<&crate::dns_store::Store>,
) -> io::Result<Vec<u8>> {
    let result: fluorite_history::Result<Vec<u8>> = match req {
        Request::Status => worker.read_status().map(status_body),
        Request::KnownApps { after } => worker
            .known_apps(after)
            .and_then(|rows| fluorite_ipc::ask::encode_known_apps(&rows).map_err(Into::into)),
        Request::RetentionGet
        | Request::RetentionSet { .. }
        | Request::DnsGet
        | Request::DnsSet { .. }
        | Request::ObservedTraffic
        | Request::ObservedNetwork => Err(invalid().into()),
        Request::Apps {
            start,
            end,
            step,
            network,
        } => worker
            .app_totals_scoped(start, end, step, network)
            .map(app_body),
        Request::LiveState => {
            let state = if recent.is_some() {
                1
            } else if unavailable || last_end.is_some() {
                2
            } else {
                0
            };
            let mut body = vec![state];
            body.extend(last_end.unwrap_or(-1).to_le_bytes());
            Ok(body)
        }
        Request::LiveWindow => recent
            .map(|r| {
                let (start, end) = r.range();
                [start.to_le_bytes(), end.to_le_bytes()].concat()
            })
            .ok_or_else(|| invalid().into()),
        Request::Countries {
            start,
            end,
            step,
            app,
            network,
        } => worker
            .country_totals(start, end, step, app, network)
            .map(country_body),
        Request::Peers { app, network } => recent.ok_or_else(|| invalid().into()).and_then(|r| {
            peer_body(
                worker,
                r,
                app,
                network,
                NameFormat {
                    include: false,
                    details: false,
                    possible: false,
                },
                store,
            )
            .map_err(Into::into)
        }),
        Request::PeersDns {
            app,
            network,
            details,
            possible,
        } => recent.ok_or_else(|| invalid().into()).and_then(|r| {
            peer_body(
                worker,
                r,
                app,
                network,
                NameFormat {
                    include: true,
                    details,
                    possible,
                },
                store,
            )
            .map_err(Into::into)
        }),
        Request::Graph {
            start,
            end,
            step,
            app,
            network,
        } => worker
            .read_graph_scoped(start, end, step, app, network)
            .map(graph_body),
    };
    match result {
        Ok(body) => frame(0, &body, RESPONSE_MAX),
        Err(_) => frame(1, &[], RESPONSE_MAX),
    }
}

pub(crate) fn dispatch_dns_settings(
    store: Option<&crate::dns_store::Store>,
    req: &Request,
) -> Option<io::Result<Vec<u8>>> {
    let result = match *req {
        Request::DnsGet => store.ok_or_else(invalid).and_then(|s| s.get()),
        Request::DnsSet { expected, desired } => store
            .ok_or_else(invalid)
            .and_then(|s| s.set(expected, desired)),
        _ => return None,
    };
    Some(match result {
        Ok(p) => frame(0, &p.encode(), RESPONSE_MAX),
        Err(_) => frame(1, &[], RESPONSE_MAX),
    })
}

// These two commands are only admitted by the authenticated installed
// collector, with a live owner-provided Settings handle. No arbitrary SQL,
// file paths, service control or firewall operations are exposed.
pub fn dispatch_settings(
    settings: Option<&fluorite_history::timeline::worker::Settings>,
    req: &Request,
) -> Option<io::Result<Vec<u8>>> {
    let result = match *req {
        Request::RetentionGet => settings
            .ok_or_else(|| io::Error::other("Settings unavailable").into())
            .and_then(|s| s.retention()),
        Request::RetentionSet { expected, desired } => settings
            .ok_or_else(|| io::Error::other("Settings unavailable").into())
            .and_then(|s| s.set_retention(expected, desired)),
        _ => return None,
    };
    Some(match result {
        Ok(value) => frame(0, &value.to_le_bytes(), RESPONSE_MAX),
        Err(_) => frame(
            1,
            b"Retention unconfirmed; refresh current settings.",
            RESPONSE_MAX,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retention_commands_require_exact_bounded_values_and_installed_handle() {
        assert_eq!(parse(7, &[]).unwrap(), Request::RetentionGet);
        assert!(parse(7, &[0]).is_err());
        let b = [
            fluorite_history::timeline::YEAR.to_le_bytes(),
            3600i64.to_le_bytes(),
        ]
        .concat();
        assert_eq!(
            parse(8, &b).unwrap(),
            Request::RetentionSet {
                expected: fluorite_history::timeline::YEAR,
                desired: 3600
            }
        );
        assert!(parse(8, &b[..15]).is_err());
        let invalid = [0i64.to_le_bytes(), 3600i64.to_le_bytes()].concat();
        assert!(parse(8, &invalid).is_err());
        let reply = dispatch_settings(None, &Request::RetentionGet)
            .unwrap()
            .unwrap();
        assert_eq!(reply[4], 1);
    }

    #[test]
    fn reject_unknown_and_malformed_requests() {
        assert_eq!(parse(1, &[]).unwrap(), Request::Status);
        assert!(parse(1, &[0]).is_err());
        assert!(parse(99, &[]).is_err());
        assert_eq!(
            parse(fluorite_ipc::preview::OP, &[]).unwrap(),
            Request::ObservedTraffic
        );
        assert!(parse(fluorite_ipc::preview::OP, &[1]).is_err());
        assert!(header(b"FLU2\x01\0\0\0\0", REQUEST_MAX).is_err());
        let mut h = frame(1, &[], REQUEST_MAX).unwrap();
        h[5..9].copy_from_slice(&((REQUEST_MAX + 1) as u32).to_le_bytes());
        assert!(header(&h, REQUEST_MAX).is_err());
    }
    fn graph(start: i64, end: i64, step: i64, app: u8) -> Vec<u8> {
        let mut b = Vec::new();
        for n in [start, end, step] {
            b.extend(n.to_le_bytes());
        }
        b.push(app);
        b
    }
    #[test]
    fn new_scope_ops_use_legacy_validated_shapes_and_reject_bad_selectors() {
        use fluorite_ipc::model::{APPS_NETWORK_OP, GRAPH_NETWORK_OP, PEERS_NETWORK_OP};
        let req = graph(0, 30, 5, 0);
        assert!(matches!(
            parse(GRAPH_NETWORK_OP, &req).unwrap(),
            Request::Graph { network: true, .. }
        ));
        assert!(matches!(
            parse(2, &req).unwrap(),
            Request::Graph { network: false, .. }
        ));
        assert!(matches!(
            parse(APPS_NETWORK_OP, &req[..24]).unwrap(),
            Request::Apps { network: true, .. }
        ));
        assert!(matches!(
            parse(6, &req[..24]).unwrap(),
            Request::Apps { network: false, .. }
        ));
        assert_eq!(
            parse(PEERS_NETWORK_OP, &[0]).unwrap(),
            Request::Peers {
                app: None,
                network: true
            }
        );
        assert!(parse(PEERS_NETWORK_OP, &[0, 0]).is_err());
        assert!(parse(GRAPH_NETWORK_OP, &graph(1, 31, 5, 0)).is_err());
        assert!(parse(APPS_NETWORK_OP, &req[..23]).is_err());
        assert_eq!(
            parse(fluorite_ipc::preview::NETWORK_OP, &[]).unwrap(),
            Request::ObservedNetwork
        );
        assert!(parse(fluorite_ipc::preview::NETWORK_OP, &[0]).is_err());
    }
    #[test]
    fn validate_ranges_and_app_selector() {
        assert!(parse(2, &graph(0, 4096, 1, 0)).is_ok());
        assert!(parse(2, &graph(0, 4097, 1, 0)).is_err());
        assert!(parse(2, &graph(0, i64::MAX, 1, 0)).is_err());
        assert!(parse(2, &graph(1, 30, 5, 0)).is_err());
        assert!(parse(2, &graph(0, 30, 0, 0)).is_err());
        assert!(parse(2, &graph(0, 30, 5, 3)).is_err());
        let mut b = graph(0, 30, 5, 2);
        b.extend(b"C:\\a.exe");
        assert!(matches!(
            parse(2, &b).unwrap(),
            Request::Graph { app: Some(_), .. }
        ));
        b.push(0);
        assert!(parse(2, &b).is_err());
    }
}
