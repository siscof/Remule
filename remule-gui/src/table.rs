// SPDX-License-Identifier: GPL-2.0-or-later
//! A sortable, multi-select list: the role of aMule's `CMuleListCtrl`
//! (click a header to sort, click again to reverse; Ctrl-click to extend the
//! selection, Ctrl+A to select every row; right-click for the row menu; double-click for the default
//! action; right-click a header to hide or show columns).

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
    /// The columns hidden, by index.
    pub hidden: BTreeSet<usize>,
    /// Those hidden until asked for, as the list starts.
    pub default_hidden: BTreeSet<usize>,
    /// The widths dragged to be forgotten when next drawn.
    pub reset_widths: bool,
    /// The columns sized to their contents when next drawn.
    pub fit_widths: bool,
    /// Without live sorting: the rows' order as last sorted, and the
    /// sorting it was for.
    pub held: Vec<u64>,
    pub held_for: Option<(usize, bool)>,
    /// The row middle-clicked in the last drawing (an index into the
    /// items), for the lists that act on it, as aMule's client lists do.
    pub middle_clicked: Option<usize>,
}

/// Rows re-sorted as their values change (aMule's live column sorting);
/// off, they keep their places until a header is clicked. Set from the
/// settings each frame.
pub static LIVE_SORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// The rows in the order held, those gone left out, new ones after them in
/// the sorted order; `sorted` alone when the sorting changed. The ids, to
/// hold next.
pub fn held_order(
    held: &[u64],
    same_sort: bool,
    sorted: Vec<usize>,
    id: impl Fn(usize) -> u64,
) -> Vec<usize> {
    if !same_sort || held.is_empty() {
        return sorted;
    }
    let place: std::collections::HashMap<u64, usize> = sorted.iter().map(|&i| (id(i), i)).collect();
    let mut out: Vec<usize> = held.iter().filter_map(|h| place.get(h).copied()).collect();
    let kept: BTreeSet<u64> = held.iter().copied().collect();
    out.extend(sorted.into_iter().filter(|&i| !kept.contains(&id(i))));
    out
}

impl TableState {
    pub fn sorted_by(col: usize, descending: bool) -> Self {
        TableState {
            sort_col: col,
            descending,
            selected: BTreeSet::new(),
            hidden: BTreeSet::new(),
            default_hidden: BTreeSet::new(),
            reset_widths: false,
            fit_widths: false,
            held: Vec::new(),
            held_for: None,
            middle_clicked: None,
        }
    }

    /// A list whose columns `hidden` start hidden.
    pub fn with_hidden(mut self, hidden: impl IntoIterator<Item = usize>) -> Self {
        self.default_hidden = hidden.into_iter().collect();
        self.hidden = self.default_hidden.clone();
        self
    }

    /// `RestoreColumnLayout(false)`: every column shown, widths kept.
    pub fn show_all_columns(&mut self) {
        self.hidden.clear();
    }

    /// `FitColumnWidths(-1)`: the columns shown sized to what they hold.
    pub fn fit_columns(&mut self) {
        self.fit_widths = true;
    }

    /// `RestoreColumnLayout(true)`: the columns the list starts with, at
    /// their first widths.
    pub fn restore_columns(&mut self) {
        self.hidden = self.default_hidden.clone();
        self.reset_widths = true;
    }

    /// Hide column `i` of `count`, or show it again; the last one shown
    /// stays.
    pub fn toggle_column(&mut self, i: usize, count: usize) {
        if !self.hidden.remove(&i) && i < count && self.visible(count).len() > 1 {
            self.hidden.insert(i);
        }
    }

    /// The columns shown, by index: all of them when every one is hidden
    /// (settings from a list that had other columns).
    pub fn visible(&self, count: usize) -> Vec<usize> {
        let v: Vec<usize> = (0..count).filter(|i| !self.hidden.contains(i)).collect();
        if v.is_empty() {
            (0..count).collect()
        } else {
            v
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
    menu: impl FnMut(&mut Ui, &T, &BTreeSet<u64>),
) -> Option<usize> {
    show_in(ui, salt, state, items, id_of, cols, menu, None)
}

/// [`show`] for a list of rows and their children (a search result's
/// other names): rows sorted among themselves, each followed by its
/// children, sorted among themselves; `parent_of` names a child's row.
#[allow(clippy::too_many_arguments)]
pub fn show_grouped<T>(
    ui: &mut Ui,
    salt: &str,
    state: &mut TableState,
    items: &[T],
    id_of: fn(&T) -> u64,
    cols: &[Col<T>],
    menu: impl FnMut(&mut Ui, &T, &BTreeSet<u64>),
    parent_of: fn(&T) -> Option<u64>,
) -> Option<usize> {
    show_in(ui, salt, state, items, id_of, cols, menu, Some(parent_of))
}

/// The rows' order: sorted by the column chosen; with `parent_of`, each
/// child after its parent (a child whose parent is not listed stands as a
/// row of its own).
pub fn order<T>(
    state: &TableState,
    items: &[T],
    id_of: fn(&T) -> u64,
    cols: &[Col<T>],
    parent_of: Option<fn(&T) -> Option<u64>>,
) -> Vec<usize> {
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
    let Some(parent_of) = parent_of else {
        return order;
    };
    let ids: BTreeSet<u64> = items.iter().map(id_of).collect();
    let is_child = |i: usize| parent_of(&items[i]).is_some_and(|p| ids.contains(&p));
    let mut out = Vec::with_capacity(order.len());
    for &i in order.iter().filter(|&&i| !is_child(i)) {
        out.push(i);
        let id = id_of(&items[i]);
        out.extend(
            order
                .iter()
                .copied()
                .filter(|&j| is_child(j) && parent_of(&items[j]) == Some(id)),
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn show_in<T>(
    ui: &mut Ui,
    salt: &str,
    state: &mut TableState,
    items: &[T],
    id_of: fn(&T) -> u64,
    cols: &[Col<T>],
    mut menu: impl FnMut(&mut Ui, &T, &BTreeSet<u64>),
    parent_of: Option<fn(&T) -> Option<u64>>,
) -> Option<usize> {
    state.middle_clicked = None;
    let mut order = order(state, items, id_of, cols, parent_of);
    // Not live: the rows where they were, until the sorting changes. (A
    // list of rows and their children is always sorted afresh.)
    if parent_of.is_none() && !LIVE_SORT.load(std::sync::atomic::Ordering::Relaxed) {
        let key = Some((state.sort_col, state.descending));
        order = held_order(&state.held, state.held_for == key, order, |i| {
            id_of(&items[i])
        });
        state.held = order.iter().map(|&i| id_of(&items[i])).collect();
        state.held_for = key;
    } else {
        state.held.clear();
        state.held_for = None;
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

    let visible = state.visible(cols.len());
    ui.push_id(salt, |ui| {
        let mut tb = TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .auto_shrink([false, false])
            .min_scrolled_height(0.0)
            .max_scroll_height(f32::INFINITY);
        // Fitting: the widths forgotten and, for this one drawing, each
        // column as wide as its contents; kept so afterwards.
        let fit = std::mem::take(&mut state.fit_widths);
        for &i in &visible {
            tb = tb.column(if fit {
                Column::auto().resizable(true).clip(true)
            } else {
                cols[i].width
            });
        }
        if std::mem::take(&mut state.reset_widths) || fit {
            tb.reset();
        }
        tb.header(22.0, |mut header| {
            for &i in &visible {
                let c = &cols[i];
                header.col(|ui| {
                    let arrow = match (state.sort_col == i, state.descending) {
                        (true, false) => " ⏶",
                        (true, true) => " ⏷",
                        _ => "",
                    };
                    let b =
                        egui::Button::new(RichText::new(format!("{}{arrow}", c.title)).strong())
                            .frame(false);
                    let r = ui.add(b);
                    if r.clicked() {
                        if state.sort_col == i {
                            state.descending = !state.descending;
                        } else {
                            state.sort_col = i;
                            state.descending = false;
                        }
                    }
                    r.on_hover_text("Click to sort; right-click to hide or show columns")
                        .context_menu(|ui| {
                            for (j, c) in cols.iter().enumerate() {
                                let mut shown = !state.hidden.contains(&j);
                                if ui.checkbox(&mut shown, c.title).changed() {
                                    state.toggle_column(j, cols.len());
                                }
                            }
                            ui.separator();
                            if ui
                                .add_enabled(
                                    !state.hidden.is_empty(),
                                    egui::Button::new("Show all columns (keep widths)"),
                                )
                                .clicked()
                            {
                                state.show_all_columns();
                                ui.close_menu();
                            }
                            if ui.button("Fit visible columns to contents").clicked() {
                                state.fit_columns();
                                ui.close_menu();
                            }
                            if ui.button("Restore default columns and widths").clicked() {
                                state.restore_columns();
                                ui.close_menu();
                            }
                        });
                });
            }
        })
        .body(|body| {
            body.rows(20.0, order.len(), |mut row| {
                let idx = order[row.index()];
                let item = &items[idx];
                let id = id_of(item);
                row.set_selected(state.selected.contains(&id));
                for &i in &visible {
                    row.col(|ui| (cols[i].show)(ui, item));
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
                // The row middle-clicked chosen alone
                // (`OnMouseMiddleClick`).
                if resp.middle_clicked() {
                    state.selected.clear();
                    state.selected.insert(id);
                    state.middle_clicked = Some(idx);
                }
                resp.context_menu(|ui| menu(ui, item, &state.selected));
            });
        });
    });
    double
}

/// The Delete key (or Backspace), pressed while no text field has the keys: the page's
/// list removes (or cancels) its selected rows, once confirmed.
pub fn delete_pressed(ui: &Ui) -> bool {
    // Backspace too, as aMule-org takes it (#2691): a Mac's main delete
    // key sends it, and some keyboards have no Delete.
    !ui.ctx().wants_keyboard_input()
        && ui.input(|i| i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace))
}

/// `key` pressed, without modifiers, while no text field has the keys:
/// a list's own key (F2 to rename).
pub fn key_free(ui: &Ui, key: egui::Key) -> bool {
    !ui.ctx().wants_keyboard_input() && ui.input(|i| i.key_pressed(key) && i.modifiers.is_none())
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
/// `total` rows pass. Ctrl+F puts the keys in it.
pub fn filter_box(ui: &mut Ui, salt: &str, filter: &mut String, shown: usize, total: usize) {
    ui.push_id(salt, |ui| {
        ui.label("🔎");
        let edit = ui.add(
            egui::TextEdit::singleline(filter)
                .hint_text("filter (Ctrl+F)")
                .desired_width(160.0),
        );
        // Ctrl+F: the first filter of the page takes the keys.
        let taken = egui::Id::new("filter_box_ctrl_f");
        let frame = ui.ctx().cumulative_pass_nr();
        if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::F))
            && ui.data(|d| d.get_temp::<u64>(taken)) != Some(frame)
        {
            ui.data_mut(|d| d.insert_temp(taken, frame));
            edit.request_focus();
        }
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
    use super::TableState;

    /// Held rows keep their places; gone ones drop out; new ones follow;
    /// a new sorting starts afresh.
    #[test]
    fn rows_are_held_without_live_sorting() {
        let id = |i: usize| [10u64, 20, 30, 40][i];
        // Sorted now: 30, 10, 40 (20 gone); held: 10, 20, 30.
        let sorted = vec![2, 0, 3];
        assert_eq!(
            super::held_order(&[10, 20, 30], true, sorted.clone(), id),
            [0, 2, 3]
        );
        assert_eq!(
            super::held_order(&[10, 20, 30], false, sorted.clone(), id),
            sorted
        );
        assert_eq!(super::held_order(&[], true, sorted.clone(), id), sorted);
    }

    /// Restored, a list hides what it started hiding, and its widths are
    /// forgotten once.
    #[test]
    fn columns_restored_as_the_list_starts() {
        let mut t = TableState::default().with_hidden([3, 4]);
        t.show_all_columns();
        t.toggle_column(0, 6);
        t.restore_columns();
        assert_eq!(t.hidden, [3, 4].into());
        assert!(t.reset_widths);
    }

    /// Rows sorted, each child after its parent, sorted among its
    /// siblings; an orphan stands alone.
    #[test]
    fn children_follow_their_parents() {
        // (id, parent, key)
        type R = (u64, Option<u64>, u32);
        let cols = [super::Col::<R> {
            title: "k",
            width: egui_extras::Column::auto(),
            cmp: |a, b| a.2.cmp(&b.2),
            show: |_, _| {},
        }];
        let items: Vec<R> = vec![
            (1, None, 5),
            (2, Some(1), 9),
            (3, Some(1), 1),
            (4, None, 2),
            (5, Some(99), 3),
        ];
        let state = super::TableState::default();
        let o = super::order(&state, &items, |r| r.0, &cols, Some(|r: &R| r.1));
        let ids: Vec<u64> = o.iter().map(|&i| items[i].0).collect();
        assert_eq!(ids, [4, 5, 1, 3, 2]);
        let flat = super::order(&state, &items, |r| r.0, &cols, None);
        assert_eq!(flat.len(), 5);
    }

    /// A column hidden and shown again; the last one shown cannot go;
    /// hidden ones past the list's end show it whole.
    #[test]
    fn columns_hide_and_show() {
        let mut t = super::TableState::default();
        t.toggle_column(1, 3);
        assert_eq!(t.visible(3), [0, 2]);
        t.toggle_column(0, 3);
        t.toggle_column(2, 3);
        assert_eq!(t.visible(3), [2]);
        t.toggle_column(1, 3);
        assert_eq!(t.visible(3), [1, 2]);
        t.hidden = [0, 1].into();
        assert_eq!(t.visible(2), [0, 1]);
    }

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
