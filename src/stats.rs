//! Capture statistics — Conversations, Endpoints, Protocol Hierarchy, and
//! field-value Distribution.
//!
//! These summarize a capture the way Wireshark's Statistics menu does, and are
//! the analytical core for "processing" (not just reading) network data. They
//! reuse the L4 parser for flows and the dissection tree for protocols.

use crate::dissect;
use crate::filter::{self, Filter};
use crate::l4;
use crate::model::Capture;
use std::collections::HashMap;

/// One conversation (bidirectional flow between two transport endpoints).
pub struct Conversation {
    pub proto: &'static str, // "TCP" / "UDP"
    pub a: String,           // "ip:port" of the endpoint seen first
    pub b: String,
    pub packets: u64,
    pub bytes: u64,
    pub a_to_b: u64, // packets a→b
    pub b_to_a: u64, // packets b→a
    pub first_us: u64,
    pub last_us: u64,
}

impl Conversation {
    /// Duration in seconds.
    pub fn duration(&self) -> f64 {
        self.last_us.saturating_sub(self.first_us) as f64 / 1e6
    }
}

struct ConvAcc {
    proto: &'static str,
    a: String,
    b: String,
    a_raw: (Vec<u8>, u16),
    packets: u64,
    bytes: u64,
    a_to_b: u64,
    b_to_a: u64,
    first_us: u64,
    last_us: u64,
}

/// All conversations, sorted by packet count (descending).
pub fn conversations(cap: &Capture) -> Vec<Conversation> {
    let mut map: HashMap<(u8, Vec<u8>, u16, Vec<u8>, u16), ConvAcc> = HashMap::new();

    for pkt in &cap.pkts {
        let l = match l4::locate(&pkt.data, pkt.linktype) {
            Some(l) => l,
            None => continue,
        };
        // Direction-independent key: order the two (ip, port) endpoints.
        let x = (l.src_ip_raw.clone(), l.src_port);
        let y = (l.dst_ip_raw.clone(), l.dst_port);
        let (lo, hi) = if x <= y { (&x, &y) } else { (&y, &x) };
        let key = (l.proto, lo.0.clone(), lo.1, hi.0.clone(), hi.1);
        let proto = if l.proto == 6 { "TCP" } else { "UDP" };

        let acc = map.entry(key).or_insert_with(|| ConvAcc {
            proto,
            a: format!("{}:{}", l.src_ip, l.src_port),
            b: format!("{}:{}", l.dst_ip, l.dst_port),
            a_raw: (l.src_ip_raw.clone(), l.src_port),
            packets: 0,
            bytes: 0,
            a_to_b: 0,
            b_to_a: 0,
            first_us: pkt.ts_us,
            last_us: pkt.ts_us,
        });
        acc.packets += 1;
        acc.bytes += pkt.origlen as u64;
        acc.first_us = acc.first_us.min(pkt.ts_us);
        acc.last_us = acc.last_us.max(pkt.ts_us);
        if (l.src_ip_raw.clone(), l.src_port) == acc.a_raw {
            acc.a_to_b += 1;
        } else {
            acc.b_to_a += 1;
        }
    }

    let mut out: Vec<Conversation> = map
        .into_values()
        .map(|c| Conversation {
            proto: c.proto,
            a: c.a,
            b: c.b,
            packets: c.packets,
            bytes: c.bytes,
            a_to_b: c.a_to_b,
            b_to_a: c.b_to_a,
            first_us: c.first_us,
            last_us: c.last_us,
        })
        .collect();
    out.sort_by(|x, y| y.packets.cmp(&x.packets));
    out
}

/// Per-endpoint (host:port) packet/byte totals, sorted by packets (descending).
pub fn endpoints(cap: &Capture) -> Vec<(String, u64, u64)> {
    let mut map: HashMap<String, (u64, u64)> = HashMap::new();
    for pkt in &cap.pkts {
        if let Some(l) = l4::locate(&pkt.data, pkt.linktype) {
            for ep in [format!("{}:{}", l.src_ip, l.src_port), format!("{}:{}", l.dst_ip, l.dst_port)] {
                let e = map.entry(ep).or_insert((0, 0));
                e.0 += 1;
                e.1 += pkt.origlen as u64;
            }
        }
    }
    let mut out: Vec<(String, u64, u64)> =
        map.into_iter().map(|(k, (p, b))| (k, p, b)).collect();
    out.sort_by(|x, y| y.1.cmp(&x.1));
    out
}

/// Per-protocol packet/byte counts (a flattened protocol hierarchy), sorted by
/// packet count. A packet counts once for each protocol layer it contains.
pub fn protocol_hierarchy(cap: &Capture) -> Vec<(String, u64, u64)> {
    let mut map: HashMap<String, (u64, u64)> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for pkt in &cap.pkts {
        let d = match dissect::dissect(pkt) {
            Some(d) => d,
            None => continue,
        };
        for layer in d.root().children() {
            let name = layer_name(&layer);
            if name.is_empty() {
                continue;
            }
            let e = map.entry(name.clone()).or_insert_with(|| {
                order.push(name.clone());
                (0, 0)
            });
            e.0 += 1;
            e.1 += pkt.origlen as u64;
        }
    }
    let mut out: Vec<(String, u64, u64)> =
        map.into_iter().map(|(k, (p, b))| (k, p, b)).collect();
    out.sort_by(|x, y| y.1.cmp(&x.1));
    out
}

/// At most this many fields per Distribution (Wireshark 5.0 allows four).
pub const DIST_MAX_FIELDS: usize = 4;

/// One Distribution row: a combination of values, one per field.
pub struct DistRow {
    /// Displayed values, one per requested field (`<missing>` if absent).
    pub values: Vec<String>,
    /// Display filter selecting exactly this combination.
    pub filter: String,
    /// Packets carrying the combination.
    pub count: u64,
}

/// Statistics ▸ Distribution (Wireshark 5.0): how often each value — or, for
/// several fields, each combination of values — occurs.
pub struct Distribution {
    pub fields: Vec<String>,
    /// Sorted by count (descending), then by values.
    pub rows: Vec<DistRow>,
    /// Packets with at least one of the fields (the percentage base).
    pub packets: u64,
    /// Packets examined.
    pub examined: u64,
}

/// Count value occurrences of `fields` (up to [`DIST_MAX_FIELDS`]) over the
/// packets at `indices` (all packets if `None`) that also pass `flt`.
///
/// A packet counts once per distinct value combination it carries (a packet
/// with `ip.addr` → src and dst counts for both addresses, as in Wireshark).
/// `resolved` shows enum names / labels instead of raw values.
pub fn distribution(
    cap: &Capture,
    indices: Option<&[usize]>,
    fields: &[String],
    flt: Option<&Filter>,
    resolved: bool,
) -> Distribution {
    const MISSING: &str = "<missing>";
    let fields: Vec<String> = fields.iter().take(DIST_MAX_FIELDS).cloned().collect();
    let mut map: HashMap<Vec<String>, (String, u64)> = HashMap::new();
    let (mut packets, mut examined) = (0u64, 0u64);
    let all: Vec<usize>;
    let idx: &[usize] = match indices {
        Some(i) => i,
        None => {
            all = (0..cap.pkts.len()).collect();
            &all
        }
    };
    for &i in idx {
        let Some(d) = dissect::dissect(&cap.pkts[i]) else { continue };
        let root = d.root();
        if let Some(f) = flt {
            if !f.eval(&root) {
                continue;
            }
        }
        examined += 1;
        // Per field: its distinct (display, filter-expr) values in this packet.
        let mut per: Vec<Vec<(String, String)>> = Vec::with_capacity(fields.len());
        let mut any = false;
        for name in &fields {
            let mut vals: Vec<(String, String)> = Vec::new();
            for f in filter::collect_fields(&root, name) {
                let shown = if resolved { dissect::field_display(&f) } else { dissect::field_value(&f) };
                let v = (shown, dissect::value_filter_expr(name, &f));
                if !vals.contains(&v) {
                    vals.push(v);
                }
            }
            if vals.is_empty() {
                vals.push((MISSING.into(), format!("!{name}")));
            } else {
                any = true;
            }
            per.push(vals);
        }
        if !any {
            continue;
        }
        packets += 1;
        // Cartesian product of the per-field values (capped: a pathological
        // packet must not explode the table).
        let mut combos: Vec<(Vec<String>, Vec<String>)> = vec![(Vec::new(), Vec::new())];
        for vals in &per {
            let mut next = Vec::new();
            for (shown, exprs) in &combos {
                for (s, e) in vals {
                    let mut s2 = shown.clone();
                    s2.push(s.clone());
                    let mut e2 = exprs.clone();
                    e2.push(e.clone());
                    next.push((s2, e2));
                }
            }
            next.truncate(256);
            combos = next;
        }
        for (shown, exprs) in combos {
            let e = map.entry(shown).or_insert_with(|| (exprs.join(" && "), 0));
            e.1 += 1;
        }
    }
    let mut rows: Vec<DistRow> =
        map.into_iter().map(|(values, (filter, count))| DistRow { values, filter, count }).collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.values.cmp(&b.values)));
    Distribution { fields, rows, packets, examined }
}

/// Parse a `field[,field…]` list (also space-separated), dropping blanks.
pub fn parse_field_list(s: &str) -> Vec<String> {
    s.split([',', ' ']).map(str::trim).filter(|f| !f.is_empty()).map(String::from).collect()
}

/// A protocol layer's short name (abbrev prefix like "ip", or its label word).
pub fn layer_name(layer: &libpcapng::Field) -> String {
    for c in layer.children() {
        if let Some((prefix, _)) = c.abbrev().split_once('.') {
            return prefix.to_string();
        }
    }
    layer.label().split([',', ' ']).next().unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Capture, Packet};

    fn tcp_frame(s: u8, d: u8, sp: u16, dp: u16) -> Vec<u8> {
        let mut f = vec![0u8; 14 + 20 + 20];
        f[12] = 0x08;
        f[14] = 0x45;
        f[14 + 9] = 6;
        f[14 + 12..14 + 16].copy_from_slice(&[10, 0, 0, s]);
        f[14 + 16..14 + 20].copy_from_slice(&[10, 0, 0, d]);
        let t = 14 + 20;
        f[t..t + 2].copy_from_slice(&sp.to_be_bytes());
        f[t + 2..t + 4].copy_from_slice(&dp.to_be_bytes());
        f[t + 12] = 5 << 4;
        f
    }

    #[test]
    fn distribution_counts_values_and_builds_filters() {
        let mut cap = Capture::default();
        cap.push(Packet::new(tcp_frame(1, 2, 5000, 80), 54, 0, 1, 0));
        cap.push(Packet::new(tcp_frame(1, 2, 5001, 80), 54, 0, 1, 0));
        cap.push(Packet::new(tcp_frame(3, 2, 5002, 443), 54, 0, 1, 0));
        let d = distribution(&cap, None, &parse_field_list("tcp.dstport"), None, false);
        assert_eq!(d.packets, 3);
        assert_eq!(d.rows.len(), 2);
        assert_eq!(d.rows[0].values, vec!["80"]);
        assert_eq!(d.rows[0].count, 2);
        assert_eq!(d.rows[0].filter, "tcp.dstport == 80");

        // Two fields: one row per combination.
        let d = distribution(&cap, None, &parse_field_list("ip.src,tcp.dstport"), None, false);
        assert_eq!(d.rows.len(), 2);
        assert_eq!(d.rows[0].values, vec!["10.0.0.1", "80"]);
        assert_eq!(d.rows[0].filter, "ip.src == 10.0.0.1 && tcp.dstport == 80");
        assert!(Filter::compile(&d.rows[0].filter).is_ok());
    }

    #[test]
    fn one_conversation_both_directions() {
        let mut cap = Capture::default();
        cap.push(Packet::new(tcp_frame(1, 2, 5000, 80), 54, 0, 1, 0));
        cap.push(Packet::new(tcp_frame(2, 1, 80, 5000), 54, 1_000_000, 1, 0));
        cap.push(Packet::new(tcp_frame(1, 2, 5000, 80), 54, 2_000_000, 1, 0));
        let convs = conversations(&cap);
        assert_eq!(convs.len(), 1);
        assert_eq!(convs[0].packets, 3);
        assert_eq!(convs[0].a_to_b, 2);
        assert_eq!(convs[0].b_to_a, 1);
        assert!((convs[0].duration() - 2.0).abs() < 1e-6);
    }
}
