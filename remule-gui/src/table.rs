// SPDX-License-Identifier: GPL-2.0-or-later
//! A sortable, multi-select list: the role of aMule's `CMuleListCtrl`
//! (click a header to sort, click again to reverse; Ctrl-click to extend the
//! selection, Ctrl+A to select every row; right-click for the row menu; double-click for the default
//! action).

use std::cmp::Ordering;
use std::collections::BTreeSet;

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui};
use egui_extras::{Column, TableBuilder};

pub struct Col<T> {
    pub title: &'static str,
    pub width: Column,
    pub cmp: fn(&T, &T) -> Ordering,
    pub show: fn(&mut Ui, &T),
}

#[derive(Default)]
pub struct TableState {
    pub sort_col: usize,
    pub descending: bool,
    pub selected: BTreeSet<u64>,
}

impl TableState {
    pub fn sorted_by(col: usize, descending: bool) -> Self {
        TableState {
            sort_col: col,
            descending,
            selected: BTreeSet::new(),
        }
    }

    /// Forget selected rows that no longer exist.
    pub fn retain(&mut self, alive: impl Fn(u64) -> bool) {
        self.selected.retain(|&id| alive(id));
    }
}

/// Draw the table. Returns the index into `items` of a double-clicked row.
pub fn show<T>(
    ui: &mut Ui,
    salt: &str,
    state: &mut TableState,
    items: &[T],
    id_of: fn(&T) -> u64,
    cols: &[Col<T>],
    mut menu: impl FnMut(&mut Ui, &T, &BTreeSet<u64>),
) -> Option<usize> {
    let mut order: Vec<usize> = (0..items.len()).collect();
    if let Some(c) = cols.get(state.sort_col) {
        order.sort_by(|&a, &b| {
            let o = (c.cmp)(&items[a], &items[b]);
            if state.descending {
                o.reverse()
            } else {
                o
            }
        });
    }
    let ctrl = ui.input(|i| i.modifiers.command);
    let mut double = None;

    // Ctrl+A over the list selects every row, unless a text field has the
    // keys.
    if ui.ui_contains_pointer()
        && !ui.ctx().wants_keyboard_input()
        && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::A))
    {
        state.selected = items.iter().map(id_of).collect();
    }

    ui.push_id(salt, |ui| {
        let mut tb = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .auto_shrink([false, false])
            .min_scrolled_height(0.0)
            .max_scroll_height(f32::INFINITY);
        for c in cols {
            tb = tb.column(c.width);
        }
        tb.header(22.0, |mut header| {
            for (i, c) in cols.iter().enumerate() {
                header.col(|ui| {
                    let arrow = match (state.sort_col == i, state.descending) {
                        (true, false) => " ⏶",
                        (true, true) => " ⏷",
                        _ => "",
                    };
                    let b =
                        egui::Button::new(RichText::new(format!("{}{arrow}", c.title)).strong())
                            .frame(false);
                    if ui.add(b).clicked() {
                        if state.sort_col == i {
                            state.descending = !state.descending;
                        } else {
                            state.sort_col = i;
                            state.descending = false;
                        }
                    }
                });
            }
        })
        .body(|body| {
            body.rows(20.0, order.len(), |mut row| {
                let idx = order[row.index()];
                let item = &items[idx];
                let id = id_of(item);
                row.set_selected(state.selected.contains(&id));
                for c in cols {
                    row.col(|ui| (c.show)(ui, item));
                }
                let resp = row.response();
                if resp.clicked() {
                    if ctrl {
                        if !state.selected.remove(&id) {
                            state.selected.insert(id);
                        }
                    } else {
                        state.selected.clear();
                        state.selected.insert(id);
                    }
                }
                if resp.secondary_clicked() && !state.selected.contains(&id) {
                    state.selected.clear();
                    state.selected.insert(id);
                }
                if resp.double_clicked() {
                    double = Some(idx);
                }
                resp.context_menu(|ui| menu(ui, item, &state.selected));
            });
        });
    });
    double
}

/// A right-aligned cell, for numbers.
pub fn right(ui: &mut Ui, text: impl Into<egui::WidgetText>) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        ui.label(text);
    });
}

/// Case-insensitive name order, as the aMule lists sort names.
pub fn by_name(a: &str, b: &str) -> Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}

/// Whether `text` passes a list's filter: every word typed appears in it,
/// whatever the case. An empty filter passes everything.
pub fn matches(filter: &str, text: &str) -> bool {
    let text = text.to_lowercase();
    filter
        .split_whitespace()
        .all(|w| text.contains(&w.to_lowercase()))
}

/// A list's filter box: what is typed, a ✖ to clear it. `shown` of
/// `total` rows pass.
pub fn filter_box(ui: &mut Ui, salt: &str, filter: &mut String, shown: usize, total: usize) {
    ui.push_id(salt, |ui| {
        ui.label("🔎");
        ui.add(
            egui::TextEdit::singleline(filter)
                .hint_text("filter")
                .desired_width(160.0),
        );
        if !filter.is_empty() {
            if ui
                .small_button("✖")
                .on_hover_text("Clear the filter")
                .clicked()
            {
                filter.clear();
            }
            ui.label(RichText::new(format!("{shown} of {total}")).weak());
        }
    });
}

#[cfg(test)]
mod tests {
    /// Every word, in any case, anywhere in the text.
    #[test]
    fn a_filter_needs_every_word() {
        use super::matches;
        assert!(matches("", "anything"));
        assert!(matches("  ", "anything"));
        assert!(matches("ubuntu", "Ubuntu 24.04 Desktop.iso"));
        assert!(matches("iso UBUNTU", "Ubuntu 24.04 Desktop.iso"));
        assert!(!matches("ubuntu debian", "Ubuntu 24.04 Desktop.iso"));
        assert!(matches("24.04", "Ubuntu 24.04 Desktop.iso"));
    }
}
