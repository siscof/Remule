// SPDX-License-Identifier: GPL-2.0-or-later
//! Media metadata read by remule itself, where aMule's helper
//! (`amule-media-probe`, [`crate::media_probe`]) is not installed: the same
//! fields as the helper gives (`src/mediaprobe`), with its rules, read with
//! Rust crates instead of its own parsers: `lofty` for audio files and
//! their tags (MP3, MP2, AAC, FLAC, Ogg Vorbis and Opus, Speex, WAV, AIFF,
//! Monkey's Audio, WavPack, Musepack, M4A), `matroska` for Matroska and
//! WebM, `mp4` for MP4 and QuickTime video, and a small RIFF reader for
//! AVI.
//!
//! As the helper: the length in whole seconds, rounded; the bitrate the
//! file's size over its length, in kbit/s, truncated; the codec named as
//! FFmpeg names it (`codecs.cpp`), a video file's video codec (an unknown
//! one left empty rather than naming the audio's), else its audio codec;
//! the container's artist, album and title. A file read but with neither a
//! length nor a codec gives nothing (`NoUsableMetadata`); one the parsers
//! refuse is unreadable (`UnreadableFile`), a verdict kept in `known.met`.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use ed2k_types::tags::Media;

use crate::media_probe::{sanitise, Outcome};

/// The kind of container, by the file's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Matroska,
    Avi,
    Mp4,
    Audio,
}

fn kind_of(path: &Path) -> Kind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "mkv" | "mka" | "mk3d" | "webm" => Kind::Matroska,
        "avi" | "divx" => Kind::Avi,
        "mp4" | "m4v" | "mov" | "qt" | "3gp" | "3g2" => Kind::Mp4,
        _ => Kind::Audio,
    }
}

/// What a parser found, before the helper's rules.
#[derive(Debug, Default)]
struct Found {
    seconds: f64,
    codec: String,
    artist: String,
    album: String,
    title: String,
}

/// `probe::probe`, in process: the file at `path` read for its metadata.
pub fn probe(path: &Path) -> Outcome {
    let size = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return Outcome::Unavailable("not a regular file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Outcome::Vanished,
        Err(e) => return Outcome::Unavailable(format!("cannot read the file ({e})")),
    };
    // A parser that panics on a hostile file says the file is unreadable,
    // as the helper's crash after its header does.
    let found = std::panic::catch_unwind(|| match kind_of(path) {
        Kind::Matroska => matroska(path),
        Kind::Avi => avi(path),
        Kind::Mp4 => mp4(path),
        Kind::Audio => audio(path),
    });
    let found = match found {
        Ok(Ok(f)) => f,
        Ok(Err(_)) | Err(_) => return Outcome::UnreadableFile,
    };
    let length = if found.seconds.is_finite() && found.seconds > 0.0 {
        (found.seconds + 0.5).floor().min(f64::from(u32::MAX)) as u32
    } else {
        0
    };
    let bitrate = if found.seconds.is_finite() && found.seconds > 0.0 {
        (size as f64 * 8.0 / found.seconds / 1000.0).min(f64::from(u32::MAX)) as u32
    } else {
        0
    };
    // The helper's codec vocabulary: lower case letters, digits and
    // underscores, at most 32.
    let codec = Some(found.codec)
        .filter(|c| {
            c.len() <= 32
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
        .unwrap_or_default();
    if length == 0 && codec.is_empty() {
        return Outcome::NoUsableMetadata;
    }
    Outcome::Extracted(Media {
        length,
        bitrate,
        codec,
        artist: sanitise(&found.artist),
        album: sanitise(&found.album),
        title: sanitise(&found.title),
    })
}

/// Audio files, through `lofty`.
fn audio(path: &Path) -> Result<Found, String> {
    use lofty::prelude::*;
    let tagged = lofty::read_from_path(path).map_err(|e| e.to_string())?;
    let mut f = Found {
        seconds: tagged.properties().duration().as_secs_f64(),
        ..Default::default()
    };
    f.codec = audio_codec(path, tagged.file_type());
    tags_from(&tagged, &mut f);
    Ok(f)
}

/// The artist, album and title of `lofty`'s first tag that has them.
fn tags_from(tagged: &lofty::file::TaggedFile, f: &mut Found) {
    use lofty::prelude::*;
    let tag = tagged.primary_tag().or_else(|| tagged.first_tag());
    if let Some(t) = tag {
        let get =
            |v: Option<std::borrow::Cow<'_, str>>| v.map(|s| s.into_owned()).unwrap_or_default();
        if f.artist.is_empty() {
            f.artist = get(t.artist());
        }
        if f.album.is_empty() {
            f.album = get(t.album());
        }
        if f.title.is_empty() {
            f.title = get(t.title());
        }
    }
}

/// The FFmpeg name of an audio file's codec.
fn audio_codec(path: &Path, ty: lofty::file::FileType) -> String {
    use lofty::config::ParseOptions;
    use lofty::file::{AudioFile, FileType};
    let open = || File::open(path).ok().map(BufReader::new);
    match ty {
        FileType::Mpeg => {
            let layer = open().and_then(|mut r| {
                lofty::mpeg::MpegFile::read_from(&mut r, ParseOptions::new())
                    .ok()
                    .map(|m| *m.properties().layer())
            });
            match layer {
                Some(lofty::mpeg::Layer::Layer1) => "mp1",
                Some(lofty::mpeg::Layer::Layer2) => "mp2",
                _ => "mp3",
            }
            .into()
        }
        FileType::Mp4 => open()
            .and_then(|mut r| {
                lofty::mp4::Mp4File::read_from(&mut r, ParseOptions::new())
                    .ok()
                    .and_then(|m| m.properties().codec())
            })
            .map_or("", |c| match c {
                lofty::mp4::Mp4Codec::AAC => "aac",
                lofty::mp4::Mp4Codec::ALAC => "alac",
                lofty::mp4::Mp4Codec::MP3 => "mp3",
                lofty::mp4::Mp4Codec::FLAC => "flac",
                _ => "",
            })
            .into(),
        FileType::Wav => wav_codec(path).unwrap_or_default(),
        FileType::Aac => "aac".into(),
        FileType::Flac => "flac".into(),
        FileType::Vorbis => "vorbis".into(),
        FileType::Opus => "opus".into(),
        FileType::Speex => "speex".into(),
        FileType::Ape => "ape".into(),
        FileType::WavPack => "wavpack".into(),
        FileType::Mpc => "musepack8".into(),
        FileType::Aiff => "pcm_s16be".into(),
        FileType::Dsf | FileType::Dff => "dsd_lsbf".into(),
        _ => String::new(),
    }
}

/// `fourccCodec`: a video FourCC, as FFmpeg names its codec.
pub fn fourcc_codec(fourcc: &[u8]) -> &'static str {
    let key: Vec<u8> = fourcc.iter().take(4).map(u8::to_ascii_uppercase).collect();
    match &key[..] {
        b"XVID" | b"DIVX" | b"DX50" | b"FMP4" | b"MP4V" | b"3IV2" | b"M4S2" | b"MP4S" | b"RMP4"
        | b"SMP4" => "mpeg4",
        b"DIV3" | b"DIV4" | b"DIV5" | b"DIV6" | b"MP43" | b"AP41" | b"COL1" | b"MPG3" => {
            "msmpeg4v3"
        }
        b"MP42" | b"DIV2" => "msmpeg4v2",
        b"MPG4" | b"MP41" => "msmpeg4v1",
        b"H264" | b"X264" | b"AVC1" | b"AVC3" | b"DAVC" | b"VSSH" => "h264",
        b"HEVC" | b"HVC1" | b"HEV1" | b"H265" | b"X265" => "hevc",
        b"AV01" => "av1",
        b"VP80" | b"VP08" => "vp8",
        b"VP90" | b"VP09" => "vp9",
        b"MJPG" | b"JPEG" | b"AVRN" | b"DMB1" | b"AVDJ" => "mjpeg",
        b"WMV1" => "wmv1",
        b"WMV2" => "wmv2",
        b"WMV3" => "wmv3",
        b"WVC1" | b"WMVA" => "vc1",
        b"HFYU" => "huffyuv",
        b"FFVH" => "ffvhuff",
        b"FFV1" => "ffv1",
        b"APCH" | b"APCN" | b"APCS" | b"APCO" | b"AP4H" | b"AP4X" => "prores",
        b"CFHD" => "cfhd",
        b"MJP2" => "jpeg2000",
        b"AVDN" | b"AVDH" => "dnxhd",
        b"S263" | b"H263" | b"U263" => "h263",
        b"FLV1" => "flv1",
        b"MPG1" | b"MP1V" => "mpeg1video",
        b"MPG2" | b"MP2V" => "mpeg2video",
        b"I420" | b"IYUV" | b"YV12" | b"UYVY" | b"YUY2" => "rawvideo",
        b"THEO" => "theora",
        _ => "",
    }
}

/// `waveCodec`: a WAVE format tag, as FFmpeg names its codec.
pub fn wave_codec(tag: u16, bits: u16, big_endian: bool) -> String {
    let endian = if big_endian { "be" } else { "le" };
    match tag {
        0x0001 => match bits {
            8 => "pcm_u8".into(),
            16 | 24 | 32 | 64 => format!("pcm_s{bits}{endian}"),
            _ => String::new(),
        },
        0x0003 => match bits {
            32 | 64 => format!("pcm_f{bits}{endian}"),
            _ => String::new(),
        },
        0x0002 => "adpcm_ms".into(),
        0x0006 => "pcm_alaw".into(),
        0x0007 => "pcm_mulaw".into(),
        0x000A => "wmavoice".into(),
        0x0011 => "adpcm_ima_wav".into(),
        0x0020 => "adpcm_yamaha".into(),
        0x0031 => "gsm_ms".into(),
        0x0050 => "mp2".into(),
        0x0055 => "mp3".into(),
        0x00FF | 0x1610 | 0x4143 | 0x706D | 0xA106 => "aac".into(),
        0x0160 => "wmav1".into(),
        0x0161 => "wmav2".into(),
        0x0162 => "wmapro".into(),
        0x0163 => "wmalossless".into(),
        0x2000 => "ac3".into(),
        0x2001 => "dts".into(),
        0xF1AC => "flac".into(),
        _ => String::new(),
    }
}

/// `matroskaCodec`: a Matroska codec ID, as FFmpeg names it.
pub fn matroska_codec(id: &str, bits: u16, private: &[u8]) -> String {
    let named = match id {
        "V_MPEG4/ISO/AVC" => "h264",
        "V_MPEGH/ISO/HEVC" => "hevc",
        "V_AV1" => "av1",
        "V_VP8" => "vp8",
        "V_VP9" => "vp9",
        "V_MPEG4/ISO/SP" | "V_MPEG4/ISO/ASP" | "V_MPEG4/ISO/AP" => "mpeg4",
        "V_MPEG4/MS/V3" => "msmpeg4v3",
        "V_MPEG1" => "mpeg1video",
        "V_MPEG2" => "mpeg2video",
        "V_THEORA" => "theora",
        "V_PRORES" => "prores",
        "V_MJPEG" => "mjpeg",
        "V_FFV1" => "ffv1",
        "V_UNCOMPRESSED" => "rawvideo",
        "A_MPEG/L3" => "mp3",
        "A_MPEG/L2" => "mp2",
        "A_MPEG/L1" => "mp1",
        "A_AC3" => "ac3",
        "A_EAC3" => "eac3",
        "A_TRUEHD" => "truehd",
        "A_MLP" => "mlp",
        "A_FLAC" => "flac",
        "A_OPUS" => "opus",
        "A_VORBIS" => "vorbis",
        "A_ALAC" => "alac",
        "A_WAVPACK4" => "wavpack",
        "A_TTA1" => "tta",
        _ => "",
    };
    if !named.is_empty() {
        return named.into();
    }
    if id.starts_with("A_AAC") {
        return "aac".into();
    }
    if id.starts_with("A_DTS") {
        return "dts".into();
    }
    match id {
        "A_PCM/INT/LIT" if bits == 8 => "pcm_u8".into(),
        "A_PCM/INT/LIT" => wave_codec(1, bits, false),
        "A_PCM/INT/BIG" if bits == 8 => "pcm_s8".into(),
        "A_PCM/INT/BIG" => wave_codec(1, bits, true),
        "A_PCM/FLOAT/IEEE" => wave_codec(3, bits, false),
        // VfW and ACM compatibility: a BITMAPINFOHEADER or a WAVEFORMATEX.
        "V_MS/VFW/FOURCC" if private.len() >= 20 => fourcc_codec(&private[16..20]).into(),
        "A_MS/ACM" if private.len() >= 16 => wave_codec(
            u16::from_le_bytes([private[0], private[1]]),
            u16::from_le_bytes([private[14], private[15]]),
            false,
        ),
        _ => String::new(),
    }
}

/// Matroska and WebM, through `matroska`: the first video track's codec,
/// else the first audio track's.
fn matroska(path: &Path) -> Result<Found, String> {
    use matroska::{Settings, Tracktype};
    let m = matroska::open(path).map_err(|e| e.to_string())?;
    let mut f = Found {
        seconds: m.info.duration.map_or(0.0, |d| d.as_secs_f64()),
        title: m.info.title.clone().unwrap_or_default(),
        ..Default::default()
    };
    let codec_of = |t: &matroska::Track| {
        let bits = match &t.settings {
            Settings::Audio(a) => a.bit_depth.unwrap_or(0).min(64) as u16,
            _ => 0,
        };
        matroska_codec(
            &t.codec_id,
            bits,
            t.codec_private.as_deref().unwrap_or_default(),
        )
    };
    // An unknown video codec stays empty, not the audio's.
    f.codec = match m.tracks.iter().find(|t| t.tracktype == Tracktype::Video) {
        Some(v) => codec_of(v),
        None => m
            .tracks
            .iter()
            .find(|t| t.tracktype == Tracktype::Audio)
            .map(codec_of)
            .unwrap_or_default(),
    };
    for tag in &m.tags {
        for s in &tag.simple {
            let text = match &s.value {
                Some(matroska::TagValue::String(v)) => v.clone(),
                _ => continue,
            };
            let slot = match s.name.to_ascii_uppercase().as_str() {
                "ARTIST" => &mut f.artist,
                "ALBUM" => &mut f.album,
                "TITLE" => &mut f.title,
                _ => continue,
            };
            if slot.is_empty() {
                *slot = text;
            }
        }
    }
    Ok(f)
}

/// MP4 and QuickTime, through `mp4` (the tracks) and `lofty` (the tags):
/// the first video track's codec, else the first audio track's.
fn mp4(path: &Path) -> Result<Found, String> {
    use mp4::{MediaType, TrackType};
    let file = File::open(path).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let r = mp4::Mp4Reader::read_header(BufReader::new(file), size).map_err(|e| e.to_string())?;
    let mut tracks: Vec<_> = r.tracks().iter().collect();
    tracks.sort_by_key(|(id, _)| **id);
    let codec_of = |t: &mp4::Mp4Track| match t.media_type() {
        Ok(MediaType::H264) => "h264".to_owned(),
        Ok(MediaType::H265) => "hevc".to_owned(),
        Ok(MediaType::VP9) => "vp9".to_owned(),
        Ok(MediaType::AAC) => "aac".to_owned(),
        _ => String::new(),
    };
    let video = tracks
        .iter()
        .find(|(_, t)| matches!(t.track_type(), Ok(TrackType::Video)));
    let mut codec = match video {
        Some((_, v)) => codec_of(v),
        None => tracks
            .iter()
            .find(|(_, t)| matches!(t.track_type(), Ok(TrackType::Audio)))
            .map(|(_, a)| codec_of(a))
            .unwrap_or_default(),
    };
    // A sample entry the crate does not know (`mp4v`, `ac-3`, `Opus`...):
    // read as `isobmff.cpp` names it.
    if codec.is_empty() {
        codec = isobmff_codec(path).unwrap_or_default();
    }
    let mut f = Found {
        seconds: r.duration().as_secs_f64(),
        codec,
        ..Default::default()
    };
    if let Ok(tagged) = lofty::read_from_path(path) {
        tags_from(&tagged, &mut f);
    }
    // Tags in an indexed `mdta` key table, which `lofty` does not read
    // (aMule-org #3005).
    if f.title.is_empty() || f.artist.is_empty() || f.album.is_empty() {
        if let Some(moov) = read_moov(path) {
            mdta_tags(&moov, &mut f);
        }
    }
    Ok(f)
}

/// `meta` and `udta/meta` of `moov` read for title, artist and album kept
/// as QuickTime `mdta` keys (`isobmff.cpp`'s `meta` with an `mdta`
/// handler): `keys` names them, `ilst` items are one-based indices into it.
/// Only these three; a field already read is kept.
fn mdta_tags(moov: &[u8], f: &mut Found) {
    let metas = boxes(moov)
        .into_iter()
        .filter(|(t, _)| t == b"meta")
        .map(|(_, b)| b)
        .chain(child(moov, b"udta").into_iter().flat_map(|u| {
            boxes(u)
                .into_iter()
                .filter(|(t, _)| t == b"meta")
                .map(|(_, b)| b)
        }));
    for m in metas {
        if m.len() < 8 {
            continue;
        }
        // ISO's `meta` is a FullBox, QuickTime's is not.
        let body = if &m[4..8] == b"hdlr" { m } else { &m[4..] };
        let items = boxes(body);
        let mdta = items
            .iter()
            .find(|(t, _)| t == b"hdlr")
            .is_some_and(|(_, h)| h.get(8..12) == Some(b"mdta"));
        let keys = items.iter().find(|(t, _)| t == b"keys").map(|(_, b)| *b);
        let list = items.iter().find(|(t, _)| t == b"ilst").map(|(_, b)| *b);
        let (true, Some(keys), Some(list)) = (mdta, keys, list) else {
            continue;
        };
        let fields = mdta_keys(keys);
        for (ty, item) in boxes(list) {
            let index = u32::from_be_bytes(ty) as usize;
            let Some(Some(field)) = index.checked_sub(1).and_then(|i| fields.get(i)) else {
                continue;
            };
            let dst = match field {
                MdtaField::Title => &mut f.title,
                MdtaField::Artist => &mut f.artist,
                MdtaField::Album => &mut f.album,
            };
            if !dst.is_empty() {
                continue;
            }
            let Some((_, d)) = boxes(item).into_iter().find(|(t, _)| t == b"data") else {
                continue;
            };
            if d.len() < 8 {
                continue;
            }
            let raw = &d[8..d.len().min(8 + MAX_TAG_READ)];
            *dst = match u32::from_be_bytes(d[0..4].try_into().unwrap()) & 0xFF_FFFF {
                1 => String::from_utf8_lossy(raw).into_owned(),
                2 => String::from_utf16_lossy(
                    &raw.as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect::<Vec<_>>(),
                ),
                _ => continue,
            };
        }
    }
}

/// The longest tag text read (`kMaxTagRead`).
const MAX_TAG_READ: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MdtaField {
    Title,
    Artist,
    Album,
}

/// `metadataKeys`: the fields a `keys` box names, by index; none for a
/// table that is cut off, or holds more than 256 keys.
fn mdta_keys(keys: &[u8]) -> Vec<Option<MdtaField>> {
    const MAX_KEYS: usize = 256;
    if keys.len() < 8 || keys[0..4] != [0; 4] {
        return Vec::new();
    }
    let count = u32::from_be_bytes(keys[4..8].try_into().unwrap()) as usize;
    if count > MAX_KEYS || count > (keys.len() - 8) / 8 {
        return Vec::new();
    }
    let mut fields = Vec::with_capacity(count);
    let mut p = 8;
    for _ in 0..count {
        if keys.len() - p < 8 {
            return Vec::new();
        }
        let size = u32::from_be_bytes(keys[p..p + 4].try_into().unwrap()) as usize;
        if size < 8 || size > keys.len() - p {
            return Vec::new();
        }
        fields.push(if size <= 72 && &keys[p + 4..p + 8] == b"mdta" {
            match &keys[p + 8..p + size] {
                b"title" | b"com.apple.quicktime.title" => Some(MdtaField::Title),
                b"artist" | b"com.apple.quicktime.artist" => Some(MdtaField::Artist),
                b"album" | b"com.apple.quicktime.album" => Some(MdtaField::Album),
                _ => None,
            }
        } else {
            None
        });
        p += size;
    }
    fields
}

/// The boxes of an ISO BMFF buffer: type and body.
fn boxes(b: &[u8]) -> Vec<([u8; 4], &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 8 <= b.len() && out.len() < 4096 {
        let size = u32::from_be_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        let ty: [u8; 4] = b[at + 4..at + 8].try_into().unwrap();
        let (head, size) = match size {
            0 => (8, b.len() - at),
            1 if at + 16 <= b.len() => {
                let s = u64::from_be_bytes(b[at + 8..at + 16].try_into().unwrap());
                (16, usize::try_from(s).unwrap_or(usize::MAX))
            }
            s => (8, s),
        };
        if size < head || at + size > b.len() {
            break;
        }
        out.push((ty, &b[at + head..at + size]));
        at += size;
    }
    out
}

fn child<'a>(b: &'a [u8], ty: &[u8; 4]) -> Option<&'a [u8]> {
    boxes(b).into_iter().find(|(t, _)| t == ty).map(|(_, d)| d)
}

/// `objectType`: the esds's DecoderConfigDescriptor's object type.
fn esds_object_type(esds: &[u8]) -> u8 {
    // Version and flags, then descriptors: tag, a length in up to four
    // 7-bit bytes, the body.
    let read_len = |b: &[u8], at: &mut usize| {
        let mut n = 0usize;
        for _ in 0..4 {
            let &c = b.get(*at)?;
            *at += 1;
            n = (n << 7) | usize::from(c & 0x7F);
            if c & 0x80 == 0 {
                return Some(n);
            }
        }
        Some(n)
    };
    let mut at = 4;
    if esds.get(at) != Some(&0x03) {
        return 0;
    }
    at += 1;
    if read_len(esds, &mut at).is_none() || at + 3 > esds.len() {
        return 0;
    }
    let flags = esds[at + 2];
    at += 3;
    if flags & 0x80 != 0 {
        at += 2;
    }
    if flags & 0x40 != 0 {
        at += 1 + usize::from(*esds.get(at).unwrap_or(&0));
    }
    if flags & 0x20 != 0 {
        at += 2;
    }
    if esds.get(at) != Some(&0x04) {
        return 0;
    }
    at += 1;
    if read_len(esds, &mut at).is_none() {
        return 0;
    }
    *esds.get(at).unwrap_or(&0)
}

/// `esdsCodec`
fn esds_codec(oti: u8, video: bool) -> &'static str {
    match (video, oti) {
        (true, 0x20) => "mpeg4",
        (true, 0x60..=0x65) => "mpeg2video",
        (true, 0x6A) => "mpeg1video",
        (true, 0x6C) => "mjpeg",
        (false, 0x40 | 0x66..=0x68) => "aac",
        (false, 0x69 | 0x6B) => "mp3",
        (false, 0xA5) => "ac3",
        (false, 0xA6) => "eac3",
        (false, 0xA9) => "dts",
        (false, 0xDD) => "vorbis",
        _ => "",
    }
}

/// `audioCodec` / `videoCodec` of `isobmff.cpp`: a sample entry's codec.
fn entry_codec(ty: &[u8; 4], body: &[u8], video: bool) -> String {
    let esds_in = |from: usize| {
        let kids = body.get(from..).unwrap_or_default();
        let found =
            child(kids, b"esds").or_else(|| child(kids, b"wave").and_then(|w| child(w, b"esds")));
        found.map_or(0, esds_object_type)
    };
    if video {
        if ty == b"mp4v" {
            return esds_codec(esds_in(78), true).into();
        }
        return fourcc_codec(ty).into();
    }
    let named = match ty {
        b"ac-3" => "ac3",
        b"ec-3" => "eac3",
        b"Opus" => "opus",
        b"fLaC" => "flac",
        b"alac" => "alac",
        b"samr" => "amr_nb",
        b"sawb" => "amr_wb",
        b"ima4" => "adpcm_ima_qt",
        b"sowt" => "pcm_s16le",
        b"in24" => "pcm_s24be",
        b"in32" => "pcm_s32be",
        b"fl32" => "pcm_f32be",
        b"fl64" => "pcm_f64be",
        b"raw " => "pcm_u8",
        b"ulaw" => "pcm_mulaw",
        b"alaw" => "pcm_alaw",
        b".mp3" => "mp3",
        b"dtsc" | b"dtsh" | b"dtsl" => "dts",
        b"mlpa" => "truehd",
        _ => "",
    };
    if !named.is_empty() {
        return named.into();
    }
    if ty == b"twos" {
        let eight = body.len() >= 20 && u16::from_be_bytes([body[18], body[19]]) == 8;
        return if eight { "pcm_s8" } else { "pcm_s16be" }.into();
    }
    if ty == b"mp4a" {
        let version = if body.len() >= 10 {
            u16::from_be_bytes([body[8], body[9]])
        } else {
            0
        };
        let from = 28
            + match version {
                1 => 16,
                2 => 36,
                _ => 0,
            };
        return esds_codec(esds_in(from), false).into();
    }
    String::new()
}

/// The first video track's codec, else the first audio track's, read
/// from `moov` (at most 64 MiB of it).
fn isobmff_codec(path: &Path) -> Option<String> {
    let moov = read_moov(path)?;
    let mut video = None;
    let mut audio = None;
    for (ty, trak) in boxes(&moov) {
        if &ty != b"trak" {
            continue;
        }
        let Some(mdia) = child(trak, b"mdia") else {
            continue;
        };
        let handler = child(mdia, b"hdlr")
            .and_then(|h| h.get(8..12))
            .unwrap_or_default();
        let stsd = child(mdia, b"minf")
            .and_then(|m| child(m, b"stbl"))
            .and_then(|s| child(s, b"stsd"));
        // Version and flags, then a count, then the entries.
        let Some(entry) = stsd.and_then(|s| boxes(s.get(8..)?).into_iter().next()) else {
            continue;
        };
        match handler {
            b"vide" if video.is_none() => video = Some(entry_codec(&entry.0, entry.1, true)),
            b"soun" if audio.is_none() => audio = Some(entry_codec(&entry.0, entry.1, false)),
            _ => {}
        }
    }
    video.or(audio)
}

/// The body of the file's `moov` box (at most 64 MiB of it).
fn read_moov(path: &Path) -> Option<Vec<u8>> {
    let mut f = BufReader::new(File::open(path).ok()?);
    let size = f.get_ref().metadata().ok()?.len();
    let mut at = 0u64;
    let moov = loop {
        if at + 8 > size {
            return None;
        }
        let h = read_at(&mut f, at, 8).ok()?;
        let mut len = u64::from(u32::from_be_bytes(h[0..4].try_into().unwrap()));
        let mut head = 8;
        if len == 1 {
            len = u64::from_be_bytes(read_at(&mut f, at + 8, 8).ok()?.try_into().ok()?);
            head = 16;
        } else if len == 0 {
            len = size - at;
        }
        if len < head {
            return None;
        }
        if &h[4..8] == b"moov" {
            let body = (len - head).min(64 << 20) as usize;
            break read_at(&mut f, at + head, body).ok()?;
        }
        at += len;
    };
    Some(moov)
}

/// A RIFF chunk: its FourCC, and where its data lies.
struct Chunk {
    id: [u8; 4],
    start: u64,
    len: u64,
}

/// The chunks between `start` and `end`.
fn chunks<R: Read + Seek>(r: &mut R, start: u64, end: u64) -> std::io::Result<Vec<Chunk>> {
    let mut out = Vec::new();
    let mut at = start;
    // A hostile file gets no more than this many chunks looked at.
    while at + 8 <= end && out.len() < 4096 {
        r.seek(SeekFrom::Start(at))?;
        let mut h = [0u8; 8];
        r.read_exact(&mut h)?;
        let len = u64::from(u32::from_le_bytes([h[4], h[5], h[6], h[7]]));
        let id = [h[0], h[1], h[2], h[3]];
        out.push(Chunk {
            id,
            start: at + 8,
            len: len.min(end.saturating_sub(at + 8)),
        });
        at += 8 + len + (len & 1);
    }
    Ok(out)
}

fn read_at<R: Read + Seek>(r: &mut R, at: u64, n: usize) -> std::io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(at))?;
    let mut b = vec![0u8; n];
    r.read_exact(&mut b)?;
    Ok(b)
}

/// AVI (`riff.cpp`): the length from the main header (microseconds per
/// frame times frames), the codec from the first video stream's format
/// (its `biCompression`, else its handler), else its first audio stream's
/// format tag; the title and artist from the INFO list.
fn avi(path: &Path) -> Result<Found, String> {
    let e = |e: std::io::Error| e.to_string();
    let mut r = BufReader::new(File::open(path).map_err(e)?);
    let size = r.get_ref().metadata().map_err(e)?.len();
    let head = read_at(&mut r, 0, 12).map_err(e)?;
    if &head[0..4] != b"RIFF" || &head[8..12] != b"AVI " {
        return Err("not an AVI file".into());
    }
    let end = (u64::from(u32::from_le_bytes([head[4], head[5], head[6], head[7]])) + 8).min(size);
    let mut f = Found::default();
    let mut audio_codec = String::new();
    for c in chunks(&mut r, 12, end).map_err(e)? {
        if &c.id != b"LIST" || c.len < 4 {
            continue;
        }
        let kind = read_at(&mut r, c.start, 4).map_err(e)?;
        let inner = chunks(&mut r, c.start + 4, c.start + c.len).map_err(e)?;
        match &kind[..] {
            b"hdrl" => {
                for h in &inner {
                    if &h.id == b"avih" && h.len >= 20 {
                        let b = read_at(&mut r, h.start, 20).map_err(e)?;
                        let us = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        let frames = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
                        f.seconds = f64::from(us) * f64::from(frames) / 1_000_000.0;
                    }
                    if &h.id != b"LIST" || h.len < 4 {
                        continue;
                    }
                    if read_at(&mut r, h.start, 4).map_err(e)? != b"strl" {
                        continue;
                    }
                    let strl = chunks(&mut r, h.start + 4, h.start + h.len).map_err(e)?;
                    let strh = strl.iter().find(|s| &s.id == b"strh" && s.len >= 8);
                    let strf = strl.iter().find(|s| &s.id == b"strf");
                    let Some(strh) = strh else { continue };
                    let sh = read_at(&mut r, strh.start, 8).map_err(e)?;
                    match &sh[0..4] {
                        b"vids" if f.codec.is_empty() => {
                            let by_format = match strf.filter(|s| s.len >= 20) {
                                Some(s) => {
                                    let bi = read_at(&mut r, s.start, 20).map_err(e)?;
                                    fourcc_codec(&bi[16..20])
                                }
                                None => "",
                            };
                            f.codec = if by_format.is_empty() {
                                fourcc_codec(&sh[4..8])
                            } else {
                                by_format
                            }
                            .into();
                        }
                        b"auds" if audio_codec.is_empty() => {
                            if let Some(s) = strf.filter(|s| s.len >= 16) {
                                let wf = read_at(&mut r, s.start, 16).map_err(e)?;
                                audio_codec = wave_codec(
                                    u16::from_le_bytes([wf[0], wf[1]]),
                                    u16::from_le_bytes([wf[14], wf[15]]),
                                    false,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
            b"INFO" => {
                for i in &inner {
                    let slot = match &i.id {
                        b"INAM" => &mut f.title,
                        b"IART" => &mut f.artist,
                        b"IPRD" => &mut f.album,
                        _ => continue,
                    };
                    let b = read_at(&mut r, i.start, i.len.min(1024) as usize).map_err(e)?;
                    let text = String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(&[]))
                        .into_owned();
                    if slot.is_empty() {
                        *slot = text;
                    }
                }
            }
            _ => {}
        }
    }
    if f.codec.is_empty() {
        f.codec = audio_codec;
    }
    Ok(f)
}

/// WAV: the `fmt ` chunk's format tag and bits (`WAVE_FORMAT_EXTENSIBLE`
/// by its sub-format).
fn wav_codec(path: &Path) -> Option<String> {
    let mut r = BufReader::new(File::open(path).ok()?);
    let size = r.get_ref().metadata().ok()?.len();
    let head = read_at(&mut r, 0, 12).ok()?;
    if &head[0..4] != b"RIFF" || &head[8..12] != b"WAVE" {
        return None;
    }
    let fmt = chunks(&mut r, 12, size)
        .ok()?
        .into_iter()
        .find(|c| &c.id == b"fmt " && c.len >= 16)?;
    let b = read_at(&mut r, fmt.start, fmt.len.min(40) as usize).ok()?;
    let mut tag = u16::from_le_bytes([b[0], b[1]]);
    let bits = u16::from_le_bytes([b[14], b[15]]);
    if tag == 0xFFFE && b.len() >= 26 {
        tag = u16::from_le_bytes([b[24], b[25]]);
    }
    Some(wave_codec(tag, bits, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "remule-media-parse-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A RIFF chunk of `id` holding `data`.
    fn chunk(id: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut v = id.to_vec();
        v.extend((data.len() as u32).to_le_bytes());
        v.extend(data);
        if data.len() % 2 == 1 {
            v.push(0);
        }
        v
    }

    fn list(kind: &[u8; 4], inner: &[Vec<u8>]) -> Vec<u8> {
        let mut d = kind.to_vec();
        for c in inner {
            d.extend(c);
        }
        chunk(b"LIST", &d)
    }

    fn riff(form: &[u8; 4], inner: &[Vec<u8>]) -> Vec<u8> {
        let mut d = form.to_vec();
        for c in inner {
            d.extend(c);
        }
        chunk(b"RIFF", &d)
    }

    /// 16-bit stereo PCM at 44.1 kHz, `secs` seconds of silence.
    fn wav(secs: u32) -> Vec<u8> {
        let mut fmt = Vec::new();
        fmt.extend(1u16.to_le_bytes());
        fmt.extend(2u16.to_le_bytes());
        fmt.extend(44100u32.to_le_bytes());
        fmt.extend((44100u32 * 4).to_le_bytes());
        fmt.extend(4u16.to_le_bytes());
        fmt.extend(16u16.to_le_bytes());
        let data = vec![0u8; (44100 * 4 * secs) as usize];
        riff(b"WAVE", &[chunk(b"fmt ", &fmt), chunk(b"data", &data)])
    }

    /// An ISO BMFF box of `ty` holding `parts`.
    fn bx(ty: &[u8; 4], parts: &[&[u8]]) -> Vec<u8> {
        let body: Vec<u8> = parts.concat();
        let mut v = ((8 + body.len()) as u32).to_be_bytes().to_vec();
        v.extend(ty);
        v.extend(body);
        v
    }

    /// A `meta` with an `mdta` handler, its `keys` and its `ilst`; ISO's
    /// (a FullBox) or QuickTime's.
    fn mdta_meta(iso: bool, keys: &[&[u8]], items: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let hdlr = bx(b"hdlr", &[&[0; 8], b"mdta", &[0; 12]]);
        let mut k = vec![0u8; 4];
        k.extend((keys.len() as u32).to_be_bytes());
        for key in keys {
            k.extend(bx(b"mdta", &[key]));
        }
        let keys = bx(b"keys", &[&k]);
        let list: Vec<u8> = items
            .iter()
            .flat_map(|(index, ty, text)| {
                let data = bx(b"data", &[&ty.to_be_bytes(), &[0; 4], text]);
                bx(&index.to_be_bytes(), &[&data])
            })
            .collect();
        let ilst = bx(b"ilst", &[&list]);
        let head: &[u8] = if iso { &[0; 4] } else { &[] };
        bx(b"meta", &[head, &hdlr, &keys, &ilst])
    }

    #[test]
    fn indexed_mdta_tags_are_read() {
        let utf16: Vec<u8> = "Álbum"
            .encode_utf16()
            .flat_map(|c| c.to_be_bytes())
            .collect();
        let items = vec![
            (1, 1, b"A title".to_vec()),
            (3, 2, utf16),
            (2, 1, b"Here".to_vec()),
            (4, 1, b"An artist".to_vec()),
            (9, 1, b"no such key".to_vec()),
        ];
        let keys: &[&[u8]] = &[
            b"com.apple.quicktime.title",
            b"com.apple.quicktime.location.ISO6709",
            b"album",
            b"artist",
        ];
        for iso in [false, true] {
            let moov = mdta_meta(iso, keys, &items);
            let mut f = Found::default();
            mdta_tags(&moov, &mut f);
            assert_eq!(
                (f.title.as_str(), f.artist.as_str(), f.album.as_str()),
                ("A title", "An artist", "Álbum"),
                "iso: {iso}"
            );
            // Under `udta` too; a field read already is kept.
            let moov = bx(b"udta", &[&mdta_meta(iso, keys, &items)]);
            let mut f = Found {
                title: "kept".into(),
                ..Default::default()
            };
            mdta_tags(&moov, &mut f);
            assert_eq!((f.title.as_str(), f.artist.as_str()), ("kept", "An artist"));
        }
    }

    #[test]
    fn a_bad_mdta_key_table_gives_nothing() {
        let items = vec![(1, 1, b"A title".to_vec())];
        let good = mdta_meta(false, &[b"title"], &items);
        let mut f = Found::default();
        mdta_tags(&good, &mut f);
        assert_eq!(f.title, "A title");
        // Its count says two keys, one is there; too many keys; no table.
        let mut cut = good.clone();
        let at = cut.windows(4).position(|w| w == b"keys").unwrap() + 8;
        cut[at + 3] = 2;
        let many: Vec<&[u8]> = vec![b"title"; 257];
        let mut no_keys = good.clone();
        no_keys[at - 4..at].copy_from_slice(b"free");
        for moov in [cut, mdta_meta(false, &many, &items), no_keys] {
            let mut f = Found::default();
            mdta_tags(&moov, &mut f);
            assert_eq!(f.title, "");
        }
        assert_eq!(mdta_keys(&[0; 7]), Vec::new());
    }

    #[test]
    fn a_wav_file_gives_its_length_bitrate_and_codec() {
        let p = dir().join("tone.wav");
        std::fs::write(&p, wav(3)).unwrap();
        let Outcome::Extracted(m) = probe(&p) else {
            panic!("{:?}", probe(&p))
        };
        assert_eq!((m.length, m.codec.as_str()), (3, "pcm_s16le"));
        // The file's size over its length, truncated.
        let size = std::fs::metadata(&p).unwrap().len() as f64;
        assert_eq!(m.bitrate, (size * 8.0 / 3.0 / 1000.0) as u32);
    }

    #[test]
    fn an_avi_file_gives_its_video_codec_length_and_title() {
        let mut avih = vec![0u8; 56];
        avih[0..4].copy_from_slice(&40_000u32.to_le_bytes()); // 25 fps
        avih[16..20].copy_from_slice(&250u32.to_le_bytes()); // 10 s
        let mut strh = vec![0u8; 56];
        strh[0..4].copy_from_slice(b"vids");
        strh[4..8].copy_from_slice(b"xvid");
        let mut bi = vec![0u8; 40];
        bi[16..20].copy_from_slice(b"XVID");
        let mut ash = vec![0u8; 56];
        ash[0..4].copy_from_slice(b"auds");
        let mut wf = vec![0u8; 18];
        wf[0..2].copy_from_slice(&0x55u16.to_le_bytes());
        let hdrl = list(
            b"hdrl",
            &[
                chunk(b"avih", &avih),
                list(b"strl", &[chunk(b"strh", &strh), chunk(b"strf", &bi)]),
                list(b"strl", &[chunk(b"strh", &ash), chunk(b"strf", &wf)]),
            ],
        );
        let info = list(
            b"INFO",
            &[chunk(b"INAM", b"A film\0"), chunk(b"IART", b"Someone\0")],
        );
        let p = dir().join("film.avi");
        std::fs::write(&p, riff(b"AVI ", &[hdrl, info, list(b"movi", &[])])).unwrap();
        let Outcome::Extracted(m) = probe(&p) else {
            panic!("{:?}", probe(&p))
        };
        assert_eq!((m.length, m.codec.as_str()), (10, "mpeg4"));
        assert_eq!((m.title.as_str(), m.artist.as_str()), ("A film", "Someone"));
    }

    #[test]
    fn a_file_nothing_reads_is_unreadable() {
        let p = dir().join("junk.mp3");
        std::fs::write(&p, vec![0x42u8; 4096]).unwrap();
        assert_eq!(probe(&p), Outcome::UnreadableFile);
        let p = dir().join("junk.avi");
        std::fs::write(&p, b"not riff at all").unwrap();
        assert_eq!(probe(&p), Outcome::UnreadableFile);
        assert_eq!(probe(&dir().join("gone.mkv")), Outcome::Vanished);
    }

    #[test]
    fn codec_names_are_ffmpegs() {
        assert_eq!(matroska_codec("V_MPEG4/ISO/AVC", 0, &[]), "h264");
        assert_eq!(matroska_codec("A_AAC/MPEG4/LC", 0, &[]), "aac");
        assert_eq!(matroska_codec("A_PCM/INT/LIT", 24, &[]), "pcm_s24le");
        assert_eq!(matroska_codec("V_UNKNOWN", 0, &[]), "");
        assert_eq!(fourcc_codec(b"dx50"), "mpeg4");
        assert_eq!(wave_codec(0xF1AC, 0, false), "flac");
    }
}
