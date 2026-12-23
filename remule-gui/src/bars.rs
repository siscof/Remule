// SPDX-License-Identifier: GPL-2.0-or-later
//! The part bars aMule's lists draw (`CMuleBarRenderer`), in the colours
//! `PartBarLegend.h` gives them: a list of spans over the file, each later
//! one painted over the earlier.

use eframe::egui::{self, Color32, Rect, Sense, Ui};
use remule_ec::model::{self, PartFile};
use remule_ec::updates::{part_bit, Peer};

/// `PARTSIZE`: the ed2k part.
pub const PARTSIZE: u64 = 9_728_000;

/// A range of the file (its ends inclusive) and its colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span {
    pub start: u64,
    pub end: u64,
    pub colour: Color32,
}

const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

/// A row's bar: the size it spans and its spans; None to draw nothing.
pub type Bar = Option<(u64, Vec<Span>)>;

/// `crHave`: the parts we have.
pub const HAVE: Color32 = rgb(104, 104, 104);
/// `crPending`: the blocks being asked for.
pub const PENDING: Color32 = rgb(255, 208, 0);
/// `crProgress`: complete, or hashed.
pub const PROGRESS: Color32 = rgb(0, 224, 0);
/// `crFlatProgress`: the completed strip over the bar.
pub const STRIP: Color32 = rgb(0, 150, 0);
/// `kBoth`: a part hashed again.
pub const HASHED: Color32 = rgb(0, 192, 0);
/// `kZeroSources`: a part no source has.
pub const MISSING: Color32 = rgb(255, 0, 0);
/// `kAvailFew`, `kAvailMany`: the fade from one source to ten.
const AVAIL_FEW: [i32; 3] = [166, 212, 238];
const AVAIL_MANY: [i32; 3] = [13, 59, 102];
/// `kAvailFull`.
const AVAIL_FULL: u32 = 10;

/// `SourceAvailabilityColour`: a part `sources` (at least one) sources
/// have, lighter for fewer.
pub fn availability(sources: u32) -> Color32 {
    let steps = (AVAIL_FULL - 1) as i32;
    let k = if sources >= AVAIL_FULL {
        steps
    } else {
        sources.max(1) as i32 - 1
    };
    let ch = |i: usize| {
        let (lo, hi) = (AVAIL_FEW[i], AVAIL_MANY[i]);
        ((2 * (lo * steps + (hi - lo) * k) + steps) / (2 * steps)) as u8
    };
    rgb(ch(0), ch(1), ch(2))
}

/// `CMuleColour::Blend`: each channel scaled by `percent`.
pub fn blend(c: Color32, percent: u32) -> Color32 {
    let f = |v: u8| (u32::from(v) * percent / 100) as u8;
    rgb(f(c.r()), f(c.g()), f(c.b()))
}

/// `CDownloadListCtrl::GetItemBarFill`: a download's bar, or None when the
/// daemon sent none (an empty file, or no bars yet).
pub fn download_spans(f: &PartFile) -> Option<Vec<Span>> {
    if f.size == 0 {
        return None;
    }
    let last = f.size - 1;
    let mut spans = Vec::new();
    if f.is_complete() || f.status == model::PS_COMPLETING {
        spans.push(Span {
            start: 0,
            end: last,
            colour: PROGRESS,
        });
        return Some(spans);
    }
    if f.hashed_parts > 0 {
        let mut left = f.hashed_parts.saturating_mul(PARTSIZE);
        if left < last {
            spans.push(Span {
                start: left + 1,
                end: last,
                colour: PENDING,
            });
        } else {
            left = last;
        }
        spans.push(Span {
            start: 0,
            end: left,
            colour: PROGRESS,
        });
        return Some(spans);
    }
    let bars = f.bars.as_ref()?;
    let part_count = f.size.div_ceil(PARTSIZE);
    let mut last_gap_end = 0;
    for &(gs, ge) in &bars.gaps {
        let start = gs / PARTSIZE;
        if gs > 0 {
            spans.push(Span {
                start: last_gap_end + 1,
                end: gs - 1,
                colour: HAVE,
            });
        }
        last_gap_end = ge;
        let end = (ge / PARTSIZE + 1).min(part_count);
        for i in start..end {
            let mut colour = match bars.part_frequency.get(i as usize) {
                Some(&n) if n > 0 => availability(n.into()),
                _ => MISSING,
            };
            if f.stopped {
                colour = blend(colour, 50);
            }
            spans.push(Span {
                start: if i == start { gs } else { PARTSIZE * i },
                end: if i == end - 1 {
                    ge
                } else {
                    PARTSIZE * (i + 1) - 1
                },
                colour,
            });
        }
    }
    spans.push(Span {
        start: last_gap_end + 1,
        end: last,
        colour: HAVE,
    });
    // The blocks asked for, those next to each other joined.
    let pending = if f.stopped {
        blend(PENDING, 50)
    } else {
        PENDING
    };
    let (mut s, mut e) = (0, 0);
    for &(bs, be) in &bars.requested {
        if bs > e + 1 {
            spans.push(Span {
                start: s,
                end: e,
                colour: pending,
            });
            (s, e) = (bs, be);
        } else {
            e = be;
        }
    }
    spans.push(Span {
        start: s,
        end: e,
        colour: pending,
    });
    Some(spans)
}

/// `SourcePartColour`'s fills, not flat: a part the source lacks, one
/// we have, the one it sends now, the one asked next, one we need.
pub const SRC_MISSING: Color32 = rgb(240, 240, 240);
pub const SRC_COMPLETE: Color32 = rgb(0, 192, 0);
pub const SRC_DOWNLOADING: Color32 = PENDING;
pub const SRC_NEXT: Color32 = rgb(255, 255, 100);
pub const SRC_NEEDED: Color32 = rgb(104, 104, 104);

/// Which bar a colour legend explains (`partbar::BarLegendKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Legend {
    /// A download's source: what it has of the file.
    SourceParts,
    /// A downloader: what it has of the file it asks us for.
    PeerParts,
    /// A shared file: how many other sources have each part.
    SharedAvailability,
    /// A shared file being hashed again.
    SharedHashing,
}

impl Legend {
    /// `LegendIntro`: what one block stands for.
    pub fn intro(self) -> &'static str {
        match self {
            Legend::SourceParts => "One block per part of the file being downloaded.",
            Legend::PeerParts => "One block per part of the shared file.",
            Legend::SharedAvailability => {
                "One block per part of the shared file, coloured by how many other sources have it."
            }
            Legend::SharedHashing => {
                "One block per part of the shared file, showing how far the re-hash has read."
            }
        }
    }

    /// `FillLegendGrid`'s rows: each colour and what it means, in aMule's
    /// order.
    pub fn rows(self) -> Vec<(Color32, String)> {
        let few = rgb(AVAIL_FEW[0] as u8, AVAIL_FEW[1] as u8, AVAIL_FEW[2] as u8);
        let many = rgb(
            AVAIL_MANY[0] as u8,
            AVAIL_MANY[1] as u8,
            AVAIL_MANY[2] as u8,
        );
        let row = |c: Color32, t: &str| (c, t.to_owned());
        match self {
            Legend::SourceParts => vec![
                row(SRC_MISSING, "This source does not have the part"),
                row(SRC_COMPLETE, "You and this source both have the part"),
                row(SRC_DOWNLOADING, "Being downloaded from this source now"),
                row(SRC_NEXT, "The next part that will be asked of this source"),
                row(SRC_NEEDED, "This source has the part and you still need it"),
            ],
            Legend::PeerParts => vec![
                row(PEER_HAS, "This peer already has the part"),
                row(PEER_LACKS, "This peer does not have the part"),
            ],
            Legend::SharedAvailability => vec![
                row(MISSING, "No other source has this part"),
                row(few, "One other source has this part"),
                (
                    many,
                    format!("{AVAIL_FULL} or more other sources have this part"),
                ),
            ],
            Legend::SharedHashing => vec![
                row(PROGRESS, "Already read back and hashed"),
                row(PENDING, "Still to be read"),
            ],
        }
    }
}

/// "Colour legend" (`MP_BARLEGEND`): a submenu showing each colour of the
/// bars `kinds` and what it means.
pub fn legend_menu(ui: &mut Ui, kinds: &[Legend]) {
    ui.menu_button("Colour legend", |ui| {
        for (i, k) in kinds.iter().enumerate() {
            if i > 0 {
                ui.separator();
            }
            ui.label(egui::RichText::new(k.intro()).weak());
            for (c, text) in k.rows() {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
                    ui.painter().rect_filled(rect, 2.0, c);
                    ui.label(text);
                });
            }
        }
    });
}

/// Whether we have part `i` of a download: complete, or no gap in it.
fn have_part(f: &PartFile, i: u64) -> bool {
    if f.is_complete() {
        return true;
    }
    let (start, end) = (i * PARTSIZE, ((i + 1) * PARTSIZE).min(f.size) - 1);
    f.bars
        .as_ref()
        .is_some_and(|b| !b.gaps.iter().any(|&(gs, ge)| gs <= end && ge >= start))
}

/// The Sources list's bar (`CGenericClientListCtrl`, `ColumnUserProgress`):
/// each part the source has, coloured by what it is to us; None until it
/// told its parts for this file.
pub fn source_spans(p: &Peer, f: &PartFile) -> Option<Vec<Span>> {
    let bits = p.part_status.as_ref()?;
    let parts = f.size.div_ceil(PARTSIZE);
    if f.size == 0 || (!bits.is_empty() && bits.len() as u64 != parts.div_ceil(8)) {
        return None;
    }
    // DS_DOWNLOADING
    let downloading = if p.download_state == 0 {
        p.last_downloading_part
    } else {
        u16::MAX
    };
    Some(
        (0..parts)
            .map(|i| {
                let mut colour = if !part_bit(bits, i as usize) {
                    SRC_MISSING
                } else if have_part(f, i) {
                    SRC_COMPLETE
                } else if i == u64::from(downloading) {
                    SRC_DOWNLOADING
                } else if i == u64::from(p.next_requested_part) {
                    SRC_NEXT
                } else {
                    SRC_NEEDED
                };
                if f.stopped {
                    colour = blend(colour, 50);
                }
                Span {
                    start: i * PARTSIZE,
                    end: ((i + 1) * PARTSIZE).min(f.size) - 1,
                    colour,
                }
            })
            .collect(),
    )
}

/// `kAvailable`, `kUnavailable`: a part a downloader has, or lacks.
pub const PEER_HAS: Color32 = rgb(104, 104, 104);
pub const PEER_LACKS: Color32 = SRC_MISSING;

/// The bar of what a downloader has of the file it asks us for
/// (`ColumnUserAvailable`), each part a whole `PARTSIZE`; None until it
/// told its parts, or when they are not for a file of `size` bytes.
pub fn peer_spans(p: &Peer, size: u64) -> Option<(u64, Vec<Span>)> {
    let bits = p.upload_part_status.as_ref()?;
    let parts = size.div_ceil(PARTSIZE);
    if parts == 0 || bits.len() as u64 != parts.div_ceil(8) {
        return None;
    }
    let spans = (0..parts)
        .map(|i| Span {
            start: i * PARTSIZE,
            end: (i + 1) * PARTSIZE - 1,
            colour: if part_bit(bits, i as usize) {
                PEER_HAS
            } else {
                PEER_LACKS
            },
        })
        .collect();
    Some((parts * PARTSIZE, spans))
}

/// What the shared files' bar draws (`partbar::ModeFor`): the parts'
/// availability, or the re-hash's progress over them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedBar {
    Availability,
    /// Parts hashed of all.
    Hashing(u64, u64),
}

/// `CSharedFilesCtrl`'s bar: while a file is hashed again, the parts
/// done in green and the rest pending; otherwise each part in its sources'
/// colour, red for none (the tail the availability does not cover too).
/// None for an empty file, or no availability told yet.
pub fn shared_spans(f: &model::SharedFile) -> Option<(SharedBar, Vec<Span>)> {
    let parts = f.size.div_ceil(PARTSIZE);
    if parts == 0 {
        return None;
    }
    let span = |i: u64| (i * PARTSIZE, ((i + 1) * PARTSIZE).min(f.size) - 1);
    if f.hashed_parts > 0 {
        // `HashedPartsClamped`: a pass done reports one past the end.
        let hashed = f.hashed_parts.min(parts);
        let end = span(hashed - 1).1;
        let mut v = Vec::new();
        if end < f.size - 1 {
            v.push(Span {
                start: end + 1,
                end: f.size - 1,
                colour: PENDING,
            });
        }
        v.push(Span {
            start: 0,
            end,
            colour: HASHED,
        });
        return Some((SharedBar::Hashing(hashed, parts), v));
    }
    let list = f.availability.as_ref()?;
    let mut v: Vec<Span> = list
        .iter()
        .take(parts as usize)
        .enumerate()
        .map(|(i, &n)| {
            let (start, end) = span(i as u64);
            Span {
                start,
                end,
                colour: if n == 0 {
                    MISSING
                } else {
                    availability(n.into())
                },
            }
        })
        .collect();
    let covered = PARTSIZE * list.len() as u64;
    if covered < f.size {
        v.push(Span {
            start: covered,
            end: f.size - 1,
            colour: MISSING,
        });
    }
    Some((SharedBar::Availability, v))
}

/// A bar cell: the spans over `size` bytes, as tall as a row.
pub fn cell(ui: &mut Ui, size: u64, spans: &[Span]) -> egui::Response {
    let h = ui
        .spacing()
        .interact_size
        .y
        .min(ui.available_height())
        .max(8.0);
    let (rect, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), Sense::hover());
    paint(ui, rect.shrink2(egui::vec2(0.0, 2.0)), size, spans);
    r
}

/// `3DDepth`: 0 draws the bars flat; 1 to 5 round them, 5 the most
/// (aMule's default 3). Set from the settings each frame.
pub static DEPTH: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(3);

/// `CBarShader::BuildModifiers`: how bright each row of the top half of a
/// rounded bar `height` rows tall is (the bottom half mirrors it).
pub fn modifiers(level: u8, height: usize) -> Vec<f64> {
    let depth = f64::from(7 - level.clamp(1, 5));
    let count = (height / 2).max(1);
    let pi_over = std::f64::consts::PI / depth;
    let base = pi_over * (depth / 2.0 - 1.0);
    let inc = if count > 1 {
        pi_over / (count - 1) as f64
    } else {
        0.0
    };
    (0..count).map(|i| (base + i as f64 * inc).sin()).collect()
}

/// A colour shaded by a modifier, each channel capped at 255.
fn shade(c: Color32, m: f64) -> Color32 {
    let f = |v: u8| (f64::from(v) * m).round().clamp(0.0, 255.0) as u8;
    Color32::from_rgb(f(c.r()), f(c.g()), f(c.b()))
}

/// Paint `spans` over a file of `size` bytes in `rect`: flat, or rounded
/// with a black border ([`DEPTH`]), as `CMuleBarRenderer` draws them.
pub fn paint(ui: &Ui, rect: Rect, size: u64, spans: &[Span]) {
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 0.0, ui.visuals().extreme_bg_color);
    if size == 0 {
        return;
    }
    let level = DEPTH.load(std::sync::atomic::Ordering::Relaxed);
    let bar = if level == 0 { rect } else { rect.shrink(1.0) };
    let x = |off: u64| bar.left() + bar.width() * (off as f64 / size as f64) as f32;
    let rows = bar.height().round().max(1.0) as usize;
    let m = (level > 0).then(|| modifiers(level, rows));
    let mut mesh = egui::Mesh::default();
    for s in spans {
        if s.end < s.start || s.start >= size {
            continue;
        }
        let xs = x(s.start)..=x(s.end.min(size - 1) + 1);
        match &m {
            None => {
                p.rect_filled(Rect::from_x_y_ranges(xs, bar.y_range()), 0.0, s.colour);
            }
            Some(m) => {
                // One mesh for the whole bar, no feathering: a row of
                // rectangles per span would be many shapes a frame.
                let h = bar.height() / rows as f32;
                for y in 0..rows {
                    let k = m[y.min(rows - 1 - y).min(m.len() - 1)];
                    let top = bar.top() + y as f32 * h;
                    mesh.add_colored_rect(
                        Rect::from_x_y_ranges(xs.clone(), top..=top + h),
                        shade(s.colour, k),
                    );
                }
            }
        }
    }
    if !mesh.is_empty() {
        p.add(egui::Shape::mesh(mesh));
    }
    if level > 0 {
        p.rect_stroke(rect, 0.0, egui::Stroke::new(1.0_f32, Color32::BLACK));
    }
}

/// The Progress column: the bar, the completed strip along its top while
/// it is still assembling, and the percentage, as `CDownloadBarRenderer`
/// draws them. A plain bar when the daemon sent none.
/// The percentage written on the downloads' bars (aMule's `ShowPercent`),
/// set from the settings each frame: the cells are drawn by plain
/// functions.
pub static SHOW_PERCENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The progress bars drawn at all, on the downloads and the clients
/// (aMule's `ShowProgBar`): without them the cells stay empty.
pub static SHOW_BARS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub fn bars_shown() -> bool {
    SHOW_BARS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The progress strip's height at the top of a download's bar.
const STRIP_HEIGHT: f32 = 3.0;

/// How far the second stroke of the bold percentage is drawn.
const BOLD_OFFSET: f32 = 0.5;

/// Where a download's percentage is centred (aMule-org #2480): in the bar
/// below the progress strip, so it does not cover the strip.
fn percent_anchor(rect: Rect) -> egui::Pos2 {
    Rect::from_min_max(egui::pos2(rect.min.x, rect.min.y + STRIP_HEIGHT), rect.max).center()
}

pub fn download_cell(ui: &mut Ui, f: &PartFile) {
    if !bars_shown() {
        return;
    }
    let show_percent = SHOW_PERCENT.load(std::sync::atomic::Ordering::Relaxed);
    let Some(spans) = download_spans(f) else {
        let color = if f.stopped || f.status == model::PS_PAUSED {
            Color32::GRAY
        } else {
            Color32::from_rgb(70, 140, 220)
        };
        let mut bar = egui::ProgressBar::new(f.progress()).fill(color);
        if show_percent {
            bar = bar.text(format!("{:.1}%", f.progress() * 100.0));
        }
        ui.add(bar);
        return;
    };
    let h = ui
        .spacing()
        .interact_size
        .y
        .min(ui.available_height())
        .max(8.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), Sense::hover());
    let rect = rect.shrink2(egui::vec2(0.0, 2.0));
    paint(ui, rect, f.size, &spans);
    let p = ui.painter_at(rect);
    let assembling = !f.is_complete() && f.status != model::PS_COMPLETING && f.hashed_parts == 0;
    if assembling {
        let w = rect.width() * f.progress();
        p.rect_filled(
            Rect::from_min_size(rect.min, egui::vec2(w, STRIP_HEIGHT)),
            0.0,
            STRIP,
        );
    }
    // The percentage: of the parts hashed while it is checked; 99.9 at
    // most until it is complete.
    let mut percent = if f.hashed_parts == 0 {
        f64::from(f.progress()) * 100.0
    } else {
        100.0 * (f.hashed_parts * PARTSIZE) as f64 / f.size as f64
    };
    if f.is_complete() {
        percent = 100.0;
    } else if percent > 99.9 {
        percent = 99.9;
    }
    let text = format!("{percent:.1}%");
    let font = egui::TextStyle::Small.resolve(ui.style());
    let c = percent_anchor(rect);
    if show_percent && f.hashed_parts == 0 {
        for d in [[-1.0, 0.0], [1.0, 0.0], [0.0, -1.0], [0.0, 1.0]] {
            p.text(
                c + egui::vec2(d[0], d[1]),
                egui::Align2::CENTER_CENTER,
                &text,
                font.clone(),
                Color32::BLACK,
            );
        }
    }
    if show_percent {
        let colour = if f.hashed_parts == 0 {
            Color32::WHITE
        } else {
            Color32::BLACK
        };
        // Bold at every size (aMule-org #2480): drawn twice, half a
        // point apart.
        for dx in [0.0, BOLD_OFFSET] {
            p.text(
                c + egui::vec2(dx, 0.0),
                egui::Align2::CENTER_CENTER,
                &text,
                font.clone(),
                colour,
            );
        }
    }
    resp.on_hover_text(format!(
        "{} of {} ({:.1}%)",
        crate::fmt::bytes(f.completed),
        crate::fmt::bytes(f.size),
        f.progress() * 100.0
    ));
}

#[cfg(test)]
mod legend_tests {
    use super::*;

    /// aMule-org #2480: the percentage sits below the strip, centred.
    #[test]
    fn the_percentage_sits_below_the_strip() {
        let r = Rect::from_min_size(egui::pos2(10.0, 20.0), egui::vec2(100.0, 17.0));
        let c = percent_anchor(r);
        assert_eq!(c.x, 60.0);
        assert_eq!(c.y, 20.0 + STRIP_HEIGHT + (17.0 - STRIP_HEIGHT) / 2.0);
    }

    /// Each legend names every colour its bar draws.
    #[test]
    fn the_legends_name_the_bars_colours() {
        assert_eq!(Legend::SourceParts.rows().len(), 5);
        assert_eq!(Legend::PeerParts.rows()[0].0, PEER_HAS);
        let avail = Legend::SharedAvailability.rows();
        assert_eq!(avail[0].0, MISSING);
        assert!(avail[2].1.starts_with("10 or more"));
        assert_eq!(Legend::SharedHashing.rows()[1].0, PENDING);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use remule_ec::model::PartBars;

    /// A source's parts: one it lacks, one we have, the one it sends, the
    /// one asked next, one we need.
    #[test]
    fn a_source_bar_as_amule_fills_it() {
        let f = PartFile {
            size: 5 * PARTSIZE,
            bars: Some(PartBars {
                gaps: vec![(PARTSIZE, 5 * PARTSIZE - 1)],
                ..Default::default()
            }),
            ..Default::default()
        };
        let p = Peer {
            part_status: Some(vec![0b11110]),
            download_state: 0,
            last_downloading_part: 2,
            next_requested_part: 3,
            ..Default::default()
        };
        let colours: Vec<Color32> = source_spans(&p, &f)
            .unwrap()
            .iter()
            .map(|s| s.colour)
            .collect();
        assert_eq!(
            colours,
            [
                SRC_MISSING,
                SRC_NEEDED,
                SRC_DOWNLOADING,
                SRC_NEXT,
                SRC_NEEDED
            ]
        );
        // A full source (an empty buffer); part 0 is ours.
        let full = Peer {
            part_status: Some(vec![]),
            download_state: 1,
            ..p.clone()
        };
        let s = source_spans(&full, &f).unwrap();
        assert_eq!(s[0].colour, SRC_COMPLETE);
        assert_eq!(s[2].colour, SRC_NEEDED);
        // Parts not told, or for a file of another size: none.
        assert!(source_spans(&Peer::default(), &f).is_none());
        let wrong = Peer {
            part_status: Some(vec![1, 1]),
            ..p
        };
        assert!(source_spans(&wrong, &f).is_none());
    }

    /// A downloader's parts of our file, each a whole part wide.
    #[test]
    fn a_peer_bar_as_amule_fills_it() {
        let p = Peer {
            upload_part_status: Some(vec![0b101]),
            ..Default::default()
        };
        let (size, s) = peer_spans(&p, 3 * PARTSIZE - 5).unwrap();
        assert_eq!(size, 3 * PARTSIZE);
        let colours: Vec<Color32> = s.iter().map(|s| s.colour).collect();
        assert_eq!(colours, [PEER_HAS, PEER_LACKS, PEER_HAS]);
        // Not told, or not this file's size: none.
        assert!(peer_spans(&Peer::default(), PARTSIZE).is_none());
        assert!(peer_spans(&p, 9 * PARTSIZE).is_none());
    }

    /// The fade's ends are `kAvailFew` and `kAvailMany`; ten sources or
    /// more are as dark as it gets.
    #[test]
    fn shared_bar_as_amule_fills_it() {
        let mut f = model::SharedFile {
            size: 2 * PARTSIZE + 10,
            ..Default::default()
        };
        assert_eq!(shared_spans(&f), None, "no availability told");
        f.availability = Some(vec![0, 3]);
        let (mode, v) = shared_spans(&f).unwrap();
        assert_eq!(mode, SharedBar::Availability);
        assert_eq!(
            v.iter()
                .map(|s| (s.start, s.end, s.colour))
                .collect::<Vec<_>>(),
            [
                (0, PARTSIZE - 1, MISSING),
                (PARTSIZE, 2 * PARTSIZE - 1, availability(3)),
                (2 * PARTSIZE, 2 * PARTSIZE + 9, MISSING),
            ]
        );
        // Hashing wins; one part past the end is clamped.
        f.hashed_parts = 1;
        let (mode, v) = shared_spans(&f).unwrap();
        assert_eq!(mode, SharedBar::Hashing(1, 3));
        assert_eq!(
            (v[0].start, v[0].end, v[0].colour),
            (PARTSIZE, 2 * PARTSIZE + 9, PENDING)
        );
        assert_eq!(
            (v[1].start, v[1].end, v[1].colour),
            (0, PARTSIZE - 1, HASHED)
        );
        f.hashed_parts = 4;
        let (mode, v) = shared_spans(&f).unwrap();
        assert_eq!(mode, SharedBar::Hashing(3, 3));
        assert_eq!(v.len(), 1);
        f.size = 0;
        assert_eq!(shared_spans(&f), None);
    }

    #[test]
    fn availability_fades_to_ten_sources() {
        assert_eq!(availability(1), rgb(166, 212, 238));
        assert_eq!(availability(10), rgb(13, 59, 102));
        assert_eq!(availability(50), availability(10));
        // Step 4 of 9: round(166 + (13-166)*4/9) = 98.
        assert_eq!(availability(5).r(), 98);
    }

    /// Have, then a gap over two parts (one part with a source, one with
    /// none), then have again; the requested blocks on top, joined.
    #[test]
    fn a_download_bar_as_amule_fills_it() {
        let f = PartFile {
            size: 3 * PARTSIZE,
            status: model::PS_READY,
            bars: Some(PartBars {
                part_frequency: vec![0, 2, 0],
                gaps: vec![(100, PARTSIZE + 99)],
                requested: vec![(100, 199), (200, 299), (1000, 1099)],
            }),
            ..Default::default()
        };
        let s = download_spans(&f).unwrap();
        let span = |start, end, colour| Span { start, end, colour };
        assert_eq!(
            s,
            [
                span(1, 99, HAVE),
                span(100, PARTSIZE - 1, MISSING),
                span(PARTSIZE, PARTSIZE + 99, availability(2)),
                span(PARTSIZE + 100, 3 * PARTSIZE - 1, HAVE),
                span(0, 0, PENDING),
                span(100, 299, PENDING),
                span(1000, 1099, PENDING),
            ]
        );
        // Stopped: the gaps and blocks at half brightness.
        let stopped = PartFile {
            stopped: true,
            ..f.clone()
        };
        assert_eq!(
            download_spans(&stopped).unwrap()[1].colour,
            blend(MISSING, 50)
        );
        // No bars sent: none drawn.
        assert!(download_spans(&PartFile { bars: None, ..f }).is_none());
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    /// `BuildModifiers`: rows brighten towards the middle, the middle
    /// row at full brightness; deeper levels darken the edges more.
    #[test]
    fn rounded_bars_shade_as_amule_shades_them() {
        let m = modifiers(3, 16);
        assert_eq!(m.len(), 8);
        assert!(m.windows(2).all(|w| w[0] <= w[1]), "{m:?}");
        assert!((m[7] - 1.0).abs() < 1e-9, "the middle at full brightness");
        let shallow = modifiers(1, 16)[0];
        let deep = modifiers(5, 16)[0];
        assert!(deep < shallow, "{deep} {shallow}");
        assert_eq!(
            shade(Color32::from_rgb(200, 100, 0), 0.5),
            Color32::from_rgb(100, 50, 0)
        );
        assert_eq!(modifiers(9, 1).len(), 1, "clamped, never empty");
    }
}
