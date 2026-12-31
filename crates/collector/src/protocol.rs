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
    RetentionSet {
        expected: i64,
        desired: i64,
    },
    LiveWindow,
    LiveState,
    ObservedTraffic,
    Apps {
        start: i64,
        end: i64,
        step: i64,
    },
    Peers {
        app: Option<AppId>,
    },
    Graph {
        start: i64,
        end: i64,
        step: i64,
        app: Option<AppId>,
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
        (fluorite_ipc::preview::OP, []) => Ok(Request::ObservedTraffic),
        (6, bytes) if bytes.len() == 24 => {
            let mut g = body.to_vec();
            g.push(0);
            match parse(2, &g)? {
                Request::Graph {
                    start,
                    end,
                    step,
                    app: None,
                } => Ok(Request::Apps { start, end, step }),
                _ => Err(invalid()),
            }
        }
        (3, [selector_kind, bytes @ ..]) if body.len() <= REQUEST_MAX => Ok(Request::Peers {
            app: selector(*selector_kind, bytes)?,
        }),
        (2, [_, ..]) if (25..=REQUEST_MAX).contains(&body.len()) => {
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
fn peer_body(
    worker: &Reader,
    recent: &crate::destination::Recent,
    app: Option<AppId>,
) -> io::Result<Vec<u8>> {
    use crate::attribution::Totals;
    let selected = app
        .as_ref()
        .map(|id| id.as_str().strip_prefix("app:").unwrap_or(id.as_str()));
    let d = recent.detail(selected);
    if d.end <= d.start {
        return Err(invalid());
    }
    let all_apps = selected.is_none();
    let g = worker
        .read_graph(d.start, d.end, 1, app)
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
    for (p, t) in rows {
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
    Ok(out)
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
    let result: fluorite_history::Result<Vec<u8>> = match req {
        Request::Status => worker.read_status().map(status_body),
        Request::RetentionGet | Request::RetentionSet { .. } | Request::ObservedTraffic => {
            Err(invalid().into())
        }
        Request::Apps { start, end, step } => worker.app_totals(start, end, step).map(app_body),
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
        Request::Peers { app } => recent
            .ok_or_else(|| invalid().into())
            .and_then(|r| peer_body(worker, r, app).map_err(Into::into)),
        Request::Graph {
            start,
            end,
            step,
            app,
        } => worker.read_graph(start, end, step, app).map(graph_body),
    };
    match result {
        Ok(body) => frame(0, &body, RESPONSE_MAX),
        Err(_) => frame(1, &[], RESPONSE_MAX),
    }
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
