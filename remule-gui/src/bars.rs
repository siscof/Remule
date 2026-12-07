// SPDX-License-Identifier: GPL-2.0-or-later
//! The part bars aMule's lists draw (`CMuleBarRenderer`), in the colours
//! `PartBarLegend.h` gives them: a list of spans over the file, each later
//! one painted over the earlier.

use eframe::egui::{self, Color32, Rect, Sense, Ui};
use remule_ec::model::{self, PartFile};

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

/// `crHave`: the parts we have.
pub const HAVE: Color32 = rgb(104, 104, 104);
/// `crPending`: the blocks being asked for.
pub const PENDING: Color32 = rgb(255, 208, 0);
/// `crProgress`: complete, or hashed.
pub const PROGRESS: Color32 = rgb(0, 224, 0);
/// `crFlatProgress`: the completed strip over the bar.
pub const STRIP: Color32 = rgb(0, 150, 0);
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

/// Paint `spans` over a file of `size` bytes in `rect`.
pub fn paint(ui: &Ui, rect: Rect, size: u64, spans: &[Span]) {
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 0.0, ui.visuals().extreme_bg_color);
    if size == 0 {
        return;
    }
    let x = |off: u64| rect.left() + rect.width() * (off as f64 / size as f64) as f32;
    for s in spans {
        if s.end < s.start || s.start >= size {
            continue;
        }
        let r = Rect::from_x_y_ranges(x(s.start)..=x(s.end.min(size - 1) + 1), rect.y_range());
        p.rect_filled(r, 0.0, s.colour);
    }
}

/// The Progress column: the bar, the completed strip along its top while
/// it is still assembling, and the percentage, as `CDownloadBarRenderer`
/// draws them. A plain bar when the daemon sent none.
pub fn download_cell(ui: &mut Ui, f: &PartFile) {
    let Some(spans) = download_spans(f) else {
        let color = if f.stopped || f.status == model::PS_PAUSED {
            Color32::GRAY
        } else {
            Color32::from_rgb(70, 140, 220)
        };
        ui.add(
            egui::ProgressBar::new(f.progress())
                .fill(color)
                .text(format!("{:.1}%", f.progress() * 100.0)),
        );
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
            Rect::from_min_size(rect.min, egui::vec2(w, 3.0)),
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
    let c = rect.center();
    if f.hashed_parts == 0 {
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
    p.text(
        c,
        egui::Align2::CENTER_CENTER,
        &text,
        font,
        if f.hashed_parts == 0 {
            Color32::WHITE
        } else {
            Color32::BLACK
        },
    );
    resp.on_hover_text(format!(
        "{} of {} ({:.1}%)",
        crate::fmt::bytes(f.completed),
        crate::fmt::bytes(f.size),
        f.progress() * 100.0
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use remule_ec::model::PartBars;

    /// The fade's ends are `kAvailFew` and `kAvailMany`; ten sources or
    /// more are as dark as it gets.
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
