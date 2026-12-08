// SPDX-License-Identifier: GPL-2.0-or-later
//! A chat captcha's image: an uncompressed Windows BMP (1, 4, 8, 24 or
//! 32 bits a pixel, rows bottom-up or top-down), as `IsValidChatCaptcha`
//! lets one through, read into RGBA for egui.

/// Width, height and RGBA pixels, top row first; `None` for what is not
/// such a BMP.
pub fn decode(data: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let r16 = |p: usize| -> Option<u32> {
        Some(u32::from(u16::from_le_bytes(
            data.get(p..p + 2)?.try_into().ok()?,
        )))
    };
    let r32 = |p: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(p..p + 4)?.try_into().ok()?))
    };
    if data.get(..2)? != b"BM" || r32(30)? != 0 {
        return None;
    }
    let offset = r32(10)? as usize;
    let header = r32(14)? as usize;
    let width = r32(18)? as usize;
    let raw_height = r32(22)? as i32;
    let bits = r16(28)? as usize;
    let height = raw_height.unsigned_abs() as usize;
    if width == 0 || height == 0 || width > 1024 || height > 1024 {
        return None;
    }
    let palette = |i: usize| -> Option<[u8; 4]> {
        let at = 14 + header + i * 4;
        let c = data.get(at..at + 3)?;
        Some([c[2], c[1], c[0], 255])
    };
    let stride = (width * bits).div_ceil(32) * 4;
    let mut out = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        // Bottom-up unless the height is negative.
        let row = if raw_height > 0 { height - 1 - y } else { y };
        let line = data.get(offset + row * stride..offset + (row + 1) * stride)?;
        for x in 0..width {
            let px = match bits {
                1 => palette(usize::from((line[x / 8] >> (7 - x % 8)) & 1))?,
                4 => palette(usize::from(
                    (line[x / 2] >> (if x % 2 == 0 { 4 } else { 0 })) & 0xF,
                ))?,
                8 => palette(usize::from(line[x]))?,
                24 => [line[x * 3 + 2], line[x * 3 + 1], line[x * 3], 255],
                32 => [line[x * 4 + 2], line[x * 4 + 1], line[x * 4], 255],
                _ => return None,
            };
            out.extend_from_slice(&px);
        }
    }
    Some((width, height, out))
}

#[cfg(test)]
mod tests {
    /// A 2x2 one-bit BMP, bottom-up: white and black.
    #[test]
    fn a_one_bit_bmp_is_read() {
        let mut b = vec![0u8; 62 + 8];
        b[0] = b'B';
        b[1] = b'M';
        let len = b.len() as u32;
        b[2..6].copy_from_slice(&len.to_le_bytes());
        b[10..14].copy_from_slice(&62u32.to_le_bytes());
        b[14..18].copy_from_slice(&40u32.to_le_bytes());
        b[18..22].copy_from_slice(&2u32.to_le_bytes());
        b[22..26].copy_from_slice(&2u32.to_le_bytes());
        b[26] = 1;
        b[28] = 1;
        b[54..58].copy_from_slice(&[255, 255, 255, 0]); // 0: white
                                                        // Bottom row: black, white; top row: white, black.
        b[62] = 0b1000_0000;
        b[66] = 0b0100_0000;
        let (w, h, px) = super::decode(&b).unwrap();
        assert_eq!((w, h), (2, 2));
        let white = [255, 255, 255, 255];
        let black = [0, 0, 0, 255];
        assert_eq!(&px[0..4], &white);
        assert_eq!(&px[4..8], &black);
        assert_eq!(&px[8..12], &black);
        assert_eq!(&px[12..16], &white);
        assert!(super::decode(&b[..60]).is_none());
    }
}
