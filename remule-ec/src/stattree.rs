// SPDX-License-Identifier: GPL-2.0-or-later
//! The statistics tree's labels (`CEC_StatTree_Node_Tag::GetDisplayString`)
//! and the values in them as aMule writes them (`OtherFunctions.cpp`:
//! `CastItoXBytes`, `CastItoIShort`, `CastSecondsToHM`, speeds), with the
//! printf-style formatting the labels use. Shared by remulecmd and
//! remule-gui.

use crate::codes::*;
use crate::tag::Tag;

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// `CastItoXBytes`: IEC units, with C's float arithmetic.
pub fn xbytes(count: u64) -> String {
    if count < 1024 {
        plural(count, "byte", "bytes")
    } else if count < 1_048_576 {
        format!("{} KiB", count >> 10)
    } else if count < 1_073_741_824 {
        format!("{:.2} MiB", (count as u32) as f32 / 1_048_576.0)
    } else if count < 1_099_511_627_776 {
        format!("{:.3} GiB", ((count / 1024) as u32) as f32 / 1_048_576.0)
    } else {
        format!("{:.3} TiB", count as f32 / 1_099_511_627_776.0)
    }
}

/// `CastItoIShort`.
pub fn ishort(count: u64) -> String {
    if count < 1000 {
        format!("{count}")
    } else if count < 1_000_000 {
        format!("{:.0}k", (count as u32) as f32 / 1000.0)
    } else if count < 1_000_000_000 {
        format!("{:.2}M", (count as u32) as f32 / 1_000_000.0)
    } else if count < 1_000_000_000_000 {
        format!("{:.2}G", ((count / 1000) as u32) as f32 / 1_000_000.0)
    } else {
        format!("{:.2}T", count as f32 / 1.0e12)
    }
}

/// `CastItoSpeed`.
pub fn speed(bytes: u32) -> String {
    if bytes < 1024 {
        plural(u64::from(bytes), "byte/sec", "bytes/sec")
    } else if bytes < 1_048_576 {
        format!("{:.2} KiB/s", f64::from(bytes) / 1024.0)
    } else {
        format!("{:.2} MiB/s", f64::from(bytes) / 1_048_576.0)
    }
}

/// `CastSecondsToHM` without milliseconds.
pub fn seconds_hm(count: u32) -> String {
    if count < 60 {
        format!("{count:02} secs")
    } else if count < 3600 {
        format!("{}:{:02} mins", count / 60, count % 60)
    } else if count < 86400 {
        format!("{}:{:02} hours", count / 3600, (count % 3600) / 60)
    } else {
        format!(
            "{} days {:02}:{:02} hours",
            count / 86400,
            (count % 86400) / 3600,
            (count % 3600) / 60
        )
    }
}

/// One value for [`cformat`].
#[derive(Clone, Debug)]
pub enum Arg {
    Int(u64),
    Double(f64),
    Str(String),
}

/// `%g` as C prints it: six significant digits, trailing zeros dropped.
fn general(v: f64, precision: usize) -> String {
    let p = precision.max(1);
    if v == 0.0 {
        return "0".into();
    }
    if !v.is_finite() {
        return format!("{v}");
    }
    let sci = format!("{:.*e}", p - 1, v);
    let exp: i32 = sci[sci.find('e').unwrap() + 1..].parse().unwrap_or(0);
    if exp < -4 || exp >= p as i32 {
        let (mantissa, _) = sci.split_once('e').unwrap();
        let mantissa = trim_zeros(mantissa);
        format!(
            "{mantissa}e{}{:02}",
            if exp < 0 { '-' } else { '+' },
            exp.abs()
        )
    } else {
        trim_zeros(&format!("{:.*}", (p as i32 - 1 - exp).max(0) as usize, v)).to_string()
    }
}

fn trim_zeros(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}

fn pad(s: String, width: usize, left: bool, zero: bool) -> String {
    let n = s.chars().count();
    if n >= width {
        return s;
    }
    let fill = width - n;
    if left {
        format!("{s}{}", " ".repeat(fill))
    } else if zero {
        let (sign, digits) = match s.strip_prefix('-') {
            Some(d) => ("-", d),
            None => ("", s.as_str()),
        };
        format!("{sign}{}{digits}", "0".repeat(fill))
    } else {
        format!("{}{s}", " ".repeat(fill))
    }
}

/// aMule's `CFormat`: printf conversions filled in order. A conversion
/// with no value left stays as written, as `CFormat::GetString` leaves it.
pub fn cformat(fmt: &str, args: &[Arg]) -> String {
    let mut out = String::new();
    let mut args = args.iter();
    let mut chars = fmt.char_indices().peekable();
    while let Some((start, c)) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        if let Some(&(_, '%')) = chars.peek() {
            chars.next();
            out.push('%');
            continue;
        }
        let (mut left, mut zero) = (false, false);
        let mut width = 0usize;
        let mut precision: Option<usize> = None;
        let mut conv = None;
        let mut end = fmt.len();
        while let Some(&(i, d)) = chars.peek() {
            chars.next();
            match d {
                '-' if width == 0 && precision.is_none() => left = true,
                '0' if width == 0 && precision.is_none() => zero = true,
                '+' | ' ' | '#' => {}
                '0'..='9' => match precision.as_mut() {
                    Some(p) => *p = *p * 10 + (d as usize - '0' as usize),
                    None => width = width * 10 + (d as usize - '0' as usize),
                },
                '.' => precision = Some(0),
                'h' | 'l' | 'L' | 'q' | 'j' | 'z' | 't' => {}
                _ => {
                    conv = Some(d);
                    end = i + d.len_utf8();
                    break;
                }
            }
        }
        let Some(conv) = conv else {
            out.push_str(&fmt[start..]);
            break;
        };
        let Some(arg) = args.next() else {
            out.push_str(&fmt[start..end]);
            continue;
        };
        let text = match (conv, arg) {
            ('d' | 'i', Arg::Int(v)) => format!("{}", *v as i64),
            ('u', Arg::Int(v)) => format!("{v}"),
            ('x', Arg::Int(v)) => format!("{v:x}"),
            ('X', Arg::Int(v)) => format!("{v:X}"),
            ('f' | 'F', Arg::Double(v)) => format!("{:.*}", precision.unwrap_or(6), v),
            ('f' | 'F', Arg::Int(v)) => format!("{:.*}", precision.unwrap_or(6), *v as f64),
            ('g' | 'G', Arg::Double(v)) => general(*v, precision.unwrap_or(6)),
            ('g' | 'G', Arg::Int(v)) => general(*v as f64, precision.unwrap_or(6)),
            ('d' | 'i' | 'u', Arg::Double(v)) => format!("{}", *v as i64),
            (_, Arg::Str(s)) => match precision {
                Some(p) if conv == 's' => s.chars().take(p).collect(),
                _ => s.clone(),
            },
            (_, Arg::Int(v)) => format!("{v}"),
            (_, Arg::Double(v)) => format!("{v}"),
        };
        out.push_str(&pad(text, width, left, zero && conv != 's'));
    }
    out
}

/// What one `EC_TAG_STAT_NODE_VALUE` puts in its label (`FormatValue`).
fn stat_value(tag: &Tag) -> Arg {
    let ty_of = |t: &Tag| {
        t.child(EC_TAG_STAT_VALUE_TYPE)
            .map_or(EC_VALUE_INTEGER, |v| v.as_int() as u8)
    };
    let extra = match tag.child(EC_TAG_STAT_NODE_VALUE) {
        Some(inner) => {
            let spec = match ty_of(inner) {
                EC_VALUE_INTEGER => "%llu",
                EC_VALUE_DOUBLE => "%.2f%%",
                _ => "%s",
            };
            cformat(&format!(" ({spec})"), &[stat_value(inner)])
        }
        None => String::new(),
    };
    match ty_of(tag) {
        EC_VALUE_INTEGER => Arg::Int(tag.as_int()),
        EC_VALUE_ISTRING => Arg::Str(format!("{}{extra}", tag.as_int() as u32)),
        EC_VALUE_BYTES => Arg::Str(xbytes(tag.as_int()) + &extra),
        EC_VALUE_ISHORT => Arg::Str(ishort(tag.as_int()) + &extra),
        EC_VALUE_TIME => Arg::Str(seconds_hm(tag.as_int() as u32) + &extra),
        EC_VALUE_SPEED => Arg::Str(speed(tag.as_int() as u32) + &extra),
        EC_VALUE_STRING => Arg::Str(tag.as_str() + &extra),
        EC_VALUE_DOUBLE => Arg::Double(tag.as_double()),
        _ => Arg::Str(String::new()),
    }
}

/// `CEC_StatTree_Node_Tag::GetDisplayString`.
pub fn stat_label(node: &Tag) -> String {
    let args: Vec<Arg> = node
        .children
        .iter()
        .filter(|c| c.name == EC_TAG_STAT_NODE_VALUE)
        .map(stat_value)
        .collect();
    cformat(&node.as_str(), &args)
}

/// `StatTree2Text`: one node a line, indented a space a level.
pub fn stat_tree(node: Option<&Tag>, depth: usize) -> String {
    let Some(node) = node else {
        return String::new();
    };
    let mut out = format!("{}{}\n", " ".repeat(depth), stat_label(node));
    for child in node.children.iter() {
        if child.name == EC_TAG_STATTREE_NODE {
            out += &stat_tree(Some(child), depth + 1);
        }
    }
    out
}

/// One node of the statistics tree, its label filled in.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StatNode {
    pub label: String,
    pub children: Vec<StatNode>,
    /// What the daemon tells beside the label, for a reader that wants the
    /// figure rather than the text: a stable key (`EC_TAG_STAT_NODE_KEY`),
    /// the exact value (`EC_TAG_STAT_NODE_RAW`), and for a ratio its
    /// session's and all-time figures (`EC_TAG_STAT_NODE_RATIO`, `_TOTAL`).
    pub key: Option<String>,
    pub raw: Option<String>,
    pub ratio: Option<f64>,
    pub ratio_total: Option<f64>,
}

impl StatNode {
    /// The tree under an `EC_TAG_STATTREE_NODE`.
    pub fn from_tag(t: &Tag) -> StatNode {
        let text = |name: u16| t.child(name).map(Tag::as_str).filter(|s| !s.is_empty());
        StatNode {
            label: stat_label(t),
            children: t
                .children
                .iter()
                .filter(|c| c.name == EC_TAG_STATTREE_NODE)
                .map(StatNode::from_tag)
                .collect(),
            key: text(EC_TAG_STAT_NODE_KEY),
            raw: text(EC_TAG_STAT_NODE_RAW),
            ratio: t.child(EC_TAG_STAT_NODE_RATIO).map(Tag::as_double),
            ratio_total: t.child(EC_TAG_STAT_NODE_RATIO_TOTAL).map(Tag::as_double),
        }
    }

    /// What a reader may want beside the label: its key, exact value and
    /// ratios, a line each; empty when the daemon told none.
    pub fn detail(&self) -> String {
        let mut out = Vec::new();
        if let Some(r) = &self.raw {
            out.push(format!("Exact value: {r}"));
        }
        if let Some(r) = self.ratio {
            out.push(format!("This session: {r:.4}"));
        }
        if let Some(r) = self.ratio_total {
            out.push(format!("In all: {r:.4}"));
        }
        if let Some(k) = &self.key {
            out.push(format!("Key: {k}"));
        }
        out.join("\n")
    }
}

impl crate::client::Client {
    /// `EC_OP_GET_STATSTREE` at full detail: the whole tree, labels filled
    /// in as the GUI shows them.
    pub fn stats_tree(&mut self) -> Result<StatNode, crate::Error> {
        self.stats_tree_capped(0)
    }

    /// The tree with each list of client versions cut to its first `cap`
    /// (`EC_TAG_STATTREE_CAPPING`, sent only when not 0, as
    /// `CStatTreeRem::DoRequery` sends aMule's `MaxClientVersions`).
    pub fn stats_tree_capped(&mut self, cap: u8) -> Result<StatNode, crate::Error> {
        let mut p = crate::tag::Packet::new(EC_OP_GET_STATSTREE).with_detail(EC_DETAIL_FULL);
        if cap != 0 {
            p = p.with(crate::tag::Tag::int(EC_TAG_STATTREE_CAPPING, cap.into()));
        }
        let reply = self.request(&p)?;
        if reply.opcode == EC_OP_FAILED {
            return Err(crate::Error::Failed(
                reply.message().unwrap_or_else(|| "request failed".into()),
            ));
        }
        reply
            .tags
            .iter()
            .find(|t| t.name == EC_TAG_STATTREE_NODE)
            .map(StatNode::from_tag)
            .ok_or_else(|| crate::Error::Failed("no statistics tree in the reply".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each node's label with its values put in, its children below it.
    #[test]
    fn a_node_keeps_its_key_exact_value_and_ratios() {
        let n = StatNode::from_tag(
            &Tag::string(EC_TAG_STATTREE_NODE, "Ratio")
                .with(Tag::int(EC_TAG_STATTREE_NODEID, 7))
                .with(Tag::string(EC_TAG_STAT_NODE_KEY, "transfer.ratio"))
                .with(Tag::string(EC_TAG_STAT_NODE_RAW, "1048576"))
                .with(Tag::double(EC_TAG_STAT_NODE_RATIO, 0.5))
                .with(Tag::double(EC_TAG_STAT_NODE_RATIO_TOTAL, 2.0)),
        );
        assert_eq!(n.label, "Ratio");
        assert_eq!(n.key.as_deref(), Some("transfer.ratio"));
        assert_eq!(
            n.detail(),
            "Exact value: 1048576\nThis session: 0.5000\nIn all: 2.0000\nKey: transfer.ratio"
        );
        assert_eq!(
            StatNode::from_tag(&Tag::string(EC_TAG_STATTREE_NODE, "x")).detail(),
            ""
        );
    }

    #[test]
    fn the_tree_reads_with_its_labels_filled_in() {
        let bytes = Tag::int(EC_TAG_STAT_NODE_VALUE, 3 * 1_048_576)
            .with(Tag::int(EC_TAG_STAT_VALUE_TYPE, EC_VALUE_BYTES.into()));
        let leaf = Tag::string(EC_TAG_STATTREE_NODE, "Downloaded Data: %s").with(bytes);
        let tree = Tag::string(EC_TAG_STATTREE_NODE, "Statistics")
            .with(Tag::string(EC_TAG_STATTREE_NODE, "Transfer").with(leaf));
        let n = StatNode::from_tag(&tree);
        assert_eq!(n.label, "Statistics");
        assert_eq!(n.children[0].label, "Transfer");
        assert_eq!(n.children[0].children[0].label, "Downloaded Data: 3.00 MiB");
    }
}
