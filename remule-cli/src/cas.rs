// SPDX-License-Identifier: GPL-2.0-or-later
//! `remule cas`: aMule's `cas` (C aMule Statistics). It reads the online
//! signature, `amulesig.dat`, that the client writes to its config
//! directory when `OnlineSignature` is on, and prints seven lines about it.
//!
//! The file is one value a line: the connection state (0 not connected,
//! 1 connected, 2 connecting), the server's name, IP and port, H or L for
//! the ID, Kad's state (0 off, 1 firewalled, 2 ok), the download and upload
//! rates, the clients on the queue, the shared files, the nick, the total
//! bytes down and up, the version, the session's bytes down and up, and the
//! uptime in seconds.

use std::path::Path;

/// What went wrong, with cas's exit status.
#[derive(Debug, PartialEq, Eq)]
pub struct CasError {
    pub message: String,
    pub status: u8,
}

fn err(message: impl Into<String>, status: u8) -> CasError {
    CasError {
        message: message.into(),
        status,
    }
}

/// The signature's fields (at least 17).
pub fn read(dir: &Path) -> Result<Vec<String>, CasError> {
    let path = dir.join("amulesig.dat");
    let bytes = std::fs::read(&path).map_err(|_| {
        err(
            format!(
                "Unable to open file {}\nCheck if you have amule online signature enabled.",
                path.display()
            ),
            2,
        )
    })?;
    if bytes.is_empty() {
        return Err(err("aMule signature file is 0 Byte, exiting.", 2));
    }
    let text = String::from_utf8_lossy(&bytes);
    // strtok: empty lines are skipped.
    let stats: Vec<String> = text
        .split('\n')
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if stats.len() < 17 {
        return Err(err("Too few fields in aMule signature file, exiting.", 2));
    }
    Ok(stats)
}

/// `convbytes`: bytes in the largest unit under 1024, two decimals.
pub fn convbytes(input: &str) -> String {
    const UNITS: [&str; 6] = ["Bytes", "KB", "MB", "GB", "TB", "PB"];
    let Ok(mut bytes) = input.parse::<f32>() else {
        return "Bad format".into();
    };
    let mut i = 0;
    while i < UNITS.len() - 1 && bytes >= 1024.0 {
        bytes /= 1024.0;
        i += 1;
    }
    format!("{bytes:.2} {}", UNITS[i])
}

/// `timeconv`: an uptime in seconds.
pub fn timeconv(input: &str) -> String {
    let count: i64 = input
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    match count {
        c if c < 0 => "?".into(),
        c if c < 60 => format!("{c:02} secs"),
        c if c < 3600 => format!("{}:{:02} mins", c / 60, c % 60),
        c if c < 86_400 => format!("{}:{:02} h", c / 3600, (c % 3600) / 60),
        c => format!("{} D {:02} h", c / 86_400, (c % 86_400) / 3600),
    }
}

/// cas's seven lines, `time` being the "Time:" line's value. An error
/// when the client is not running (an uptime of 0).
pub fn lines(s: &[String], time: &str) -> Result<Vec<String>, CasError> {
    if s[16].starts_with('0') {
        return Err(err("aMule is not running", 3));
    }
    let mut out = Vec::with_capacity(7);
    out.push(if s[0].starts_with('2') {
        format!("aMule {} is connecting\n", s[13])
    } else {
        format!(
            "aMule {} has been running for {}\n",
            s[13],
            timeconv(&s[16])
        )
    });
    let mut l1 = if s[0].starts_with('0') && s[5].starts_with('0') {
        format!("{} is not connected ", s[10])
    } else if s[0].starts_with('0') {
        format!("{} is connected to ", s[10])
    } else {
        format!(
            "{} is connected to {} [{}:{}] with ",
            s[10], s[1], s[2], s[3]
        )
    };
    let id = if s[4].starts_with('H') {
        "HighID | "
    } else if s[4].starts_with('L') {
        "LowID | "
    } else {
        ""
    };
    l1.push_str(&if s[5].starts_with('2') {
        format!("{id}Kad: ok \n")
    } else if s[5].starts_with('1') {
        format!("{id}Kad: firewalled \n")
    } else if id.is_empty() {
        "but running\n".to_owned()
    } else {
        format!("{id}Kad: off \n")
    });
    out.push(l1);
    out.push(format!(
        "Total Download: {}, Upload: {}\n",
        convbytes(&s[11]),
        convbytes(&s[12])
    ));
    out.push(format!(
        "Session Download: {}, Upload: {}\n",
        convbytes(&s[14]),
        convbytes(&s[15])
    ));
    out.push(format!("Download: {} kB/s, Upload: {} kB/s\n", s[6], s[7]));
    out.push(format!(
        "Sharing: {} file(s), Clients on queue: {}\n",
        s[9], s[8]
    ));
    out.push(format!("Time: {time}\n"));
    Ok(out)
}

/// The time now as cas shows it (`%b %d %Y, %H:%M`), local where the
/// system says how, else UTC.
pub fn now_text() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (y, mo, d, h, mi) = local_civil(secs);
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!("{} {d:02} {y}, {h:02}:{mi:02}", MONTHS[(mo - 1) as usize])
}

#[cfg(unix)]
fn local_civil(secs: i64) -> (i64, u32, u32, u32, u32) {
    // SAFETY: localtime_r fills the zeroed struct it is given.
    unsafe {
        let t: libc::time_t = secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&t, &mut tm).is_null() {
            return (
                i64::from(tm.tm_year) + 1900,
                (tm.tm_mon + 1) as u32,
                tm.tm_mday as u32,
                tm.tm_hour as u32,
                tm.tm_min as u32,
            );
        }
    }
    utc_civil(secs)
}

#[cfg(not(unix))]
fn local_civil(secs: i64) -> (i64, u32, u32, u32, u32) {
    utc_civil(secs)
}

/// Civil date and time from Unix seconds (Howard Hinnant's algorithm).
fn utc_civil(secs: i64) -> (i64, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32)
}

/// The tool: the lines printed, or the error and its status.
pub fn run(dir: &Path) -> Result<String, CasError> {
    let stats = read(dir)?;
    Ok(lines(&stats, &now_text())?.concat())
}

/// The page written when `casrc` names no template: the same tags as
/// cas's own `tmp.html`.
pub const DEFAULT_TEMPLATE: &str = "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>Info Page (generated by #VERSION#)</title>\n</head>\n<body>\n<h1>#CLIENT#</h1>\n<table>\n<tr><td>Nick</td><td>#NICK#</td></tr>\n<tr><td>Server</td><td>#SERVER# [#IP#:#PORT#]</td></tr>\n<tr><td>Download</td><td>#DOWNLOADRATE#</td></tr>\n<tr><td>Upload</td><td>#UPLOADRATE#</td></tr>\n<tr><td>Clients on queue</td><td>#QUEUE#</td></tr>\n<tr><td>Shared files</td><td>#NUMSHARE#</td></tr>\n<tr><td>Session</td><td>#SESSIONDOWN# down, #SESSIONUP# up</td></tr>\n<tr><td>Total</td><td>#TOTALDOWN# down, #TOTALUP# up</td></tr>\n</table>\n</body>\n</html>\n";

/// `create_html`: the template with cas's tags filled in (every
/// occurrence, as its `replace` does). Rates in kB/s, byte counts raw.
pub fn html(stats: &[String], lines: &[String], template: &str) -> String {
    let version = format!("cas {}", env!("CARGO_PKG_VERSION"));
    let up = format!("{} kB/s", stats[7]);
    let down = format!("{} kB/s", stats[6]);
    let pairs: [(&str, &str); 14] = [
        ("#VERSION#", &version),
        ("#CLIENT#", &lines[0]),
        ("#NICK#", &stats[10]),
        ("#UPLOADRATE#", &up),
        ("#DOWNLOADRATE#", &down),
        ("#QUEUE#", &stats[8]),
        ("#NUMSHARE#", &stats[9]),
        ("#SESSIONUP#", &stats[15]),
        ("#SESSIONDOWN#", &stats[14]),
        ("#TOTALUP#", &stats[12]),
        ("#TOTALDOWN#", &stats[11]),
        ("#SERVER#", &stats[1]),
        ("#IP#", &stats[2]),
        ("#PORT#", &stats[3]),
    ];
    let mut out = template.to_owned();
    for (tag, value) in pairs {
        out = out.replace(tag, value);
    }
    out
}

/// What `casrc` says about the picture (`readconfig`).
#[derive(Debug, Clone, PartialEq)]
pub struct PictureConf {
    /// A TrueType font, its size in points.
    pub font: String,
    pub font_size: f32,
    /// The PNG the text is written on.
    pub source: String,
    /// Each line's place (x, the baseline's y) and whether it is drawn.
    pub lines: [(i32, i32, bool); 7],
    /// 0: PNG, else JPEG.
    pub img_type: u8,
}

/// `writeconfig`'s defaults, for keys `casrc` leaves out.
impl Default for PictureConf {
    fn default() -> Self {
        PictureConf {
            font: String::new(),
            font_size: 10.5,
            source: String::new(),
            lines: [
                (23, 17, true),
                (23, 34, true),
                (23, 51, true),
                (23, 68, true),
                (23, 85, true),
                (23, 102, true),
                (23, 119, true),
            ],
            img_type: 0,
        }
    }
}

const LINE_KEYS: [&str; 7] = [
    "first_line",
    "second_line",
    "third_line",
    "fourth_line",
    "fifth_line",
    "sixth_line",
    "seventh_line",
];

/// The value of a `key value...` line (the rest of it, so a path may hold
/// spaces).
fn casrc_value<'a>(casrc: &'a str, key: &str) -> Option<&'a str> {
    casrc.lines().find_map(|l| {
        let rest = l.trim_start().strip_prefix(key)?;
        rest.starts_with([' ', '\t']).then(|| rest.trim())
    })
}

/// `readconfig` for the picture.
pub fn picture_conf(casrc: &str) -> PictureConf {
    let mut c = PictureConf::default();
    if let Some(v) = casrc_value(casrc, "font") {
        c.font = v.to_owned();
    }
    if let Some(v) = casrc_value(casrc, "font_size").and_then(|v| v.parse().ok()) {
        c.font_size = v;
    }
    if let Some(v) = casrc_value(casrc, "source_image") {
        c.source = v.to_owned();
    }
    for (i, k) in LINE_KEYS.iter().enumerate() {
        if let Some(v) = casrc_value(casrc, k) {
            let parts: Vec<i32> = v.split(',').filter_map(|p| p.trim().parse().ok()).collect();
            if let [x, y, on] = parts[..] {
                c.lines[i] = (x, y, on == 1);
            }
        }
    }
    if let Some(v) = casrc_value(casrc, "img_type").and_then(|v| v.parse().ok()) {
        c.img_type = v;
    }
    c
}

/// `writeconfig`: the `casrc` cas makes when there is none, to be edited.
pub fn default_casrc() -> String {
    "# cas config file\n#\n# font - full path to a ttf font\n# font_size - size the font\n# source_image - image where the text will be written\n# *_line - x,y,[1/0] enabled or disabled\n\nfont \nfont_size 10.5\nsource_image \nfirst_line 23,17,1\nsecond_line 23,34,1\nthird_line 23,51,1\nfourth_line 23,68,1\nfifth_line 23,85,1\nsixth_line 23,102,1\nseventh_line 23,119,1\ntemplate \nimg_type 0\n".to_owned()
}

/// `createimage`: the lines written in white on the source image, each at
/// its place (`gdImageStringFT`: the size in points at 96 dpi, the y the
/// baseline's), as PNG or JPEG bytes.
pub fn picture(
    conf: &PictureConf,
    lines: &[String],
    font: &[u8],
    source: &[u8],
) -> Result<Vec<u8>, String> {
    use ab_glyph::{Font, FontRef, PxScale, ScaleFont};
    let font =
        FontRef::try_from_slice(font).map_err(|_| "font not found\ncheck casrc".to_owned())?;
    let mut img = image::load_from_memory_with_format(source, image::ImageFormat::Png)
        .map_err(|_| "Error loading source image (not a valid png image file?).".to_owned())?
        .to_rgba8();
    let scale = PxScale::from(conf.font_size * 96.0 / 72.0);
    let scaled = font.as_scaled(scale);
    for (text, &(x, y, on)) in lines.iter().zip(conf.lines.iter()) {
        if !on {
            continue;
        }
        let mut caret = x as f32;
        let mut last = None;
        for ch in text.trim_end_matches('\n').chars() {
            let id = scaled.glyph_id(ch);
            if let Some(prev) = last {
                caret += scaled.kern(prev, id);
            }
            let glyph = id.with_scale_and_position(scale, ab_glyph::point(caret, y as f32));
            caret += scaled.h_advance(id);
            last = Some(id);
            let Some(outline) = font.outline_glyph(glyph) else {
                continue;
            };
            let b = outline.px_bounds();
            outline.draw(|gx, gy, cov| {
                let px = b.min.x as i32 + gx as i32;
                let py = b.min.y as i32 + gy as i32;
                if px < 0 || py < 0 || px as u32 >= img.width() || py as u32 >= img.height() {
                    return;
                }
                let p = img.get_pixel_mut(px as u32, py as u32);
                for c in 0..3 {
                    let v = f32::from(p[c]);
                    p[c] = (v + (255.0 - v) * cov.clamp(0.0, 1.0)).round() as u8;
                }
            });
        }
    }
    let mut out = std::io::Cursor::new(Vec::new());
    let r = if conf.img_type == 0 {
        img.write_to(&mut out, image::ImageFormat::Png)
    } else {
        image::DynamicImage::ImageRgba8(img)
            .to_rgb8()
            .write_to(&mut out, image::ImageFormat::Jpeg)
    };
    r.map_err(|e| format!("Could not create image! ({e})"))?;
    Ok(out.into_inner())
}

/// `-o`/`-P`: the picture written (`aMule-online-sign.png` or `.jpg` in
/// the config directory, or the folder or file given), from `casrc`; one
/// is made, to be edited, when there is none. What to say.
pub fn write_picture(dir: &Path, out: Option<&str>) -> Result<String, CasError> {
    let rc = dir.join("casrc");
    let Ok(text) = std::fs::read_to_string(&rc) else {
        std::fs::write(&rc, default_casrc())
            .map_err(|e| err(format!("Could not read config file ({e})"), 4))?;
        return Ok(format!(
            "{} created, please edit it and then rerun cas",
            rc.display()
        ));
    };
    let conf = picture_conf(&text);
    let stats = read(dir)?;
    let lines = lines(&stats, &now_text())?;
    let font = std::fs::read(&conf.font).map_err(|_| err("font not found\ncheck casrc", 5))?;
    let source =
        std::fs::read(&conf.source).map_err(|_| err("source_image not found\ncheck casrc", 5))?;
    let bytes = picture(&conf, &lines, &font, &source).map_err(|e| err(e, 5))?;
    let name = if conf.img_type == 0 {
        "aMule-online-sign.png"
    } else {
        "aMule-online-sign.jpg"
    };
    let path = match out {
        None => dir.join(name),
        Some(p) if p.ends_with(['/', std::path::MAIN_SEPARATOR]) => Path::new(p).join(name),
        Some(p) => std::path::PathBuf::from(p),
    };
    std::fs::write(&path, bytes).map_err(|e| err(format!("Could not create image! ({e})"), 5))?;
    Ok("Online Signature picture created.".to_owned())
}

/// `casrc`'s `template`: the rest of its line, when there is one.
pub fn casrc_template(casrc: &str) -> Option<String> {
    casrc.lines().find_map(|l| {
        let l = l.trim_start();
        let rest = l.strip_prefix("template")?;
        if !rest.starts_with([' ', '\t']) {
            return None;
        }
        let v = rest.trim();
        (!v.is_empty()).then(|| v.to_owned())
    })
}

/// `-p`/`-H`: the page written to `out` (a folder, ending in a separator,
/// gets `aMule-online-sign.html`; default: the config directory), with
/// the template `casrc` names there, else [`DEFAULT_TEMPLATE`]. Where it
/// went.
pub fn write_page(dir: &Path, out: Option<&str>) -> Result<std::path::PathBuf, CasError> {
    let stats = read(dir)?;
    let lines = lines(&stats, &now_text())?;
    let template = match std::fs::read_to_string(dir.join("casrc"))
        .ok()
        .and_then(|c| casrc_template(&c))
    {
        Some(path) => std::fs::read_to_string(&path)
            .map_err(|e| err(format!("{path}\nCould not open file: {e}"), 43))?,
        None => DEFAULT_TEMPLATE.to_owned(),
    };
    const NAME: &str = "aMule-online-sign.html";
    let path = match out {
        None => dir.join(NAME),
        Some(p) if p.ends_with(['/', std::path::MAIN_SEPARATOR]) => Path::new(p).join(NAME),
        Some(p) => std::path::PathBuf::from(p),
    };
    std::fs::write(&path, html(&stats, &lines, &template))
        .map_err(|e| err(format!("Could not create the HTML Page. ({e})"), 1))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(state: &str, id: &str, kad: &str, uptime: &str) -> Vec<String> {
        [
            state,
            "eMule Sunrise",
            "1.2.3.4",
            "4661",
            id,
            kad,
            "12.5",
            "3.0",
            "7",
            "42",
            "nick",
            "1073741824",
            "1536",
            "2.3.3",
            "100",
            "0",
            uptime,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    #[test]
    fn the_lines_are_cas_lines() {
        let l = lines(&sig("1", "H", "2", "3725"), "Dec 11 2026, 10:00").unwrap();
        assert_eq!(
            l.concat(),
            "aMule 2.3.3 has been running for 1:02 h\n\
             nick is connected to eMule Sunrise [1.2.3.4:4661] with HighID | Kad: ok \n\
             Total Download: 1.00 GB, Upload: 1.50 KB\n\
             Session Download: 100.00 Bytes, Upload: 0.00 Bytes\n\
             Download: 12.5 kB/s, Upload: 3.0 kB/s\n\
             Sharing: 42 file(s), Clients on queue: 7\n\
             Time: Dec 11 2026, 10:00\n"
        );
        let l = lines(&sig("0", "", "0", "59"), "t").unwrap();
        assert_eq!(l[0], "aMule 2.3.3 has been running for 59 secs\n");
        assert_eq!(l[1], "nick is not connected but running\n");
        let l = lines(&sig("0", "", "1", "90000"), "t").unwrap();
        assert_eq!(l[0], "aMule 2.3.3 has been running for 1 D 01 h\n");
        assert_eq!(l[1], "nick is connected to Kad: firewalled \n");
        assert_eq!(
            lines(&sig("2", "L", "0", "5"), "t").unwrap()[0],
            "aMule 2.3.3 is connecting\n"
        );
        assert_eq!(lines(&sig("1", "H", "0", "0"), "t").unwrap_err().status, 3);
    }

    #[test]
    fn the_page_fills_cas_tags() {
        let s = sig("1", "H", "2", "61");
        let l = lines(&s, "t").unwrap();
        let page = html(
            &s,
            &l,
            "#NICK# #UPLOADRATE# #NICK# #SERVER# [#IP#:#PORT#] #TOTALDOWN#",
        );
        assert_eq!(
            page,
            "nick 3.0 kB/s nick eMule Sunrise [1.2.3.4:4661] 1073741824"
        );
        assert_eq!(
            casrc_template("# cas\nfont x\ntemplate /usr/share/cas/my tmp.html  \n"),
            Some("/usr/share/cas/my tmp.html".into())
        );
        assert_eq!(casrc_template("templates x\n"), None);
        let d = std::env::temp_dir().join(format!("remule-cas-page-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("amulesig.dat"), s.join("\n")).unwrap();
        let p = write_page(&d, None).unwrap();
        assert_eq!(p, d.join("aMule-online-sign.html"));
        assert!(std::fs::read_to_string(&p)
            .unwrap()
            .contains("<td>nick</td>"));
        std::fs::write(
            d.join("casrc"),
            format!("template {}\n", d.join("t.html").display()),
        )
        .unwrap();
        std::fs::write(d.join("t.html"), "[#QUEUE#]").unwrap();
        let out = d.join("out.html");
        write_page(&d, Some(out.to_str().unwrap())).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "[7]");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn casrc_is_read_as_cas_reads_it() {
        let c = picture_conf(
            "# x\nfont /usr/share/fonts/My Font.ttf\nfont_size 12\nsource_image /s.png\nthird_line 5,60,0\nimg_type 1\n",
        );
        assert_eq!(c.font, "/usr/share/fonts/My Font.ttf");
        assert_eq!(
            (c.font_size, c.source.as_str(), c.img_type),
            (12.0, "/s.png", 1)
        );
        assert_eq!(c.lines[2], (5, 60, false));
        assert_eq!(c.lines[0], (23, 17, true), "the default");
        assert_eq!(picture_conf(&default_casrc()), PictureConf::default());
    }

    /// The lines drawn in white on the source; a disabled line not.
    #[test]
    fn the_picture_carries_the_lines() {
        let mut src = image::RgbaImage::new(300, 140);
        for p in src.pixels_mut() {
            *p = image::Rgba([10, 20, 30, 255]);
        }
        let mut png = std::io::Cursor::new(Vec::new());
        src.write_to(&mut png, image::ImageFormat::Png).unwrap();
        let mut conf = PictureConf::default();
        conf.lines[1].2 = false;
        let lines: Vec<String> = (0..7).map(|i| format!("Line number {i}\n")).collect();
        let out = picture(
            &conf,
            &lines,
            epaint_default_fonts::UBUNTU_LIGHT,
            png.get_ref(),
        )
        .unwrap();
        let img = image::load_from_memory(&out).unwrap().to_rgba8();
        let lit = |y0: u32, y1: u32| {
            (y0..y1)
                .flat_map(|y| (0..300).map(move |x| (x, y)))
                .filter(|&(x, y)| img.get_pixel(x, y)[0] > 128)
                .count()
        };
        assert!(lit(5, 18) > 20, "the first line drawn");
        assert_eq!(lit(25, 35), 0, "the second line left out");
        assert!(lit(40, 52) > 20, "the third drawn");
        conf.img_type = 1;
        let jpg = picture(
            &conf,
            &lines,
            epaint_default_fonts::UBUNTU_LIGHT,
            png.get_ref(),
        )
        .unwrap();
        assert_eq!(&jpg[..2], &[0xFF, 0xD8], "a JPEG");
        assert!(picture(&conf, &lines, b"not a font", png.get_ref()).is_err());
    }

    #[test]
    fn a_missing_or_short_file_is_told() {
        let d = std::env::temp_dir().join(format!("remule-cas-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(read(&d).unwrap_err().status, 2);
        std::fs::write(d.join("amulesig.dat"), "1\n2\n").unwrap();
        assert!(read(&d).unwrap_err().message.starts_with("Too few fields"));
        std::fs::remove_dir_all(&d).unwrap();
        assert_eq!(utc_civil(0), (1970, 1, 1, 0, 0));
        assert_eq!(utc_civil(1_765_447_200), (2025, 12, 11, 10, 0));
    }
}
