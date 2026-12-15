// SPDX-License-Identifier: GPL-2.0-or-later
//! `--geometry` (`CamuleGuiBase::InitGui`): the window's size and place in
//! X11's form, `[=][<width>{xX}<height>][{+-}<xoffset>{+-}<yoffset>]`. A
//! negative offset counts from the right or bottom of the screen; without
//! one the window goes to the top left. Width and height are needed for
//! any of it to count.

/// An offset from the left or top (`false`), or from the right or bottom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offset {
    pub from_end: bool,
    pub by: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Geometry {
    pub width: i64,
    pub height: i64,
    pub x: Option<Offset>,
    pub y: Option<Offset>,
}

/// The digits at the start of `s`, and what follows.
fn number(s: &str) -> Option<(i64, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    Some((s[..end].parse().ok()?, &s[end..]))
}

/// The geometry, or `None` when it has no width and height.
pub fn parse(s: &str) -> Option<Geometry> {
    let s = s.strip_prefix('=').unwrap_or(s);
    let (width, rest) = number(s)?;
    let rest = rest.strip_prefix(['x', 'X'])?;
    let (height, mut rest) = number(rest)?;
    let mut offset = || -> Option<Offset> {
        let from_end = match rest.chars().next()? {
            '+' => false,
            '-' => true,
            _ => return None,
        };
        let (by, r) = number(&rest[1..])?;
        rest = r;
        Some(Offset { from_end, by })
    };
    let x = offset();
    let y = x.and_then(|_| offset());
    Some(Geometry {
        width,
        height,
        x,
        y,
    })
}

impl Geometry {
    /// Where the window's top left goes on a screen this big.
    pub fn position(&self, screen: (f32, f32)) -> (f32, f32) {
        let place = |o: Option<Offset>, extent: i64, screen: f32| match o {
            None => 0.0,
            Some(Offset {
                from_end: false,
                by,
            }) => by as f32,
            Some(Offset { from_end: true, by }) => screen - (extent + by) as f32,
        };
        (
            place(self.x, self.width, screen.0),
            place(self.y, self.height, screen.1),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_is_read_as_x11_writes_it() {
        assert_eq!(
            parse("=800x600+10-20"),
            Some(Geometry {
                width: 800,
                height: 600,
                x: Some(Offset {
                    from_end: false,
                    by: 10
                }),
                y: Some(Offset {
                    from_end: true,
                    by: 20
                }),
            })
        );
        let g = parse("1024X768").unwrap();
        assert_eq!((g.x, g.y), (None, None));
        assert_eq!(g.position((1920.0, 1080.0)), (0.0, 0.0));
        let g = parse("800x600-0-0").unwrap();
        assert_eq!(g.position((1920.0, 1080.0)), (1120.0, 480.0));
        assert_eq!(parse("800"), None, "no height");
        assert_eq!(parse("+10+10"), None, "no size");
    }
}
