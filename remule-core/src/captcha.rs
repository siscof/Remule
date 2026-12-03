// SPDX-License-Identifier: GPL-2.0-or-later
//! The chat captcha (`CCaptchaGenerator`, `MatchesChatCaptchaAnswer`): a
//! few letters drawn from 5×7 block glyphs, each scaled, turned and
//! sheared a little, with light noise, as a one-bit BMP sent in
//! `OP_CHATCAPTCHAREQ`.

use rand::Rng;

/// The letters a captcha is made of: the digits 2, 5, 6 and 8 are left
/// out, being too like Z, S, G and B.
const ALPHABET: &[u8; 29] = b"ABCDEFGHJKLMNPQRSTUVWXYZ13479";

/// Each letter's rows, the high of five bits the leftmost column.
const GLYPHS: [[u8; 7]; 29] = [
    [14, 17, 17, 31, 17, 17, 17], // A
    [30, 17, 17, 30, 17, 17, 30], // B
    [14, 17, 16, 16, 16, 17, 14], // C
    [30, 17, 17, 17, 17, 17, 30], // D
    [31, 16, 16, 30, 16, 16, 31], // E
    [31, 16, 16, 30, 16, 16, 16], // F
    [14, 17, 16, 23, 17, 17, 15], // G
    [17, 17, 17, 31, 17, 17, 17], // H
    [7, 2, 2, 2, 18, 18, 12],     // J
    [17, 18, 20, 24, 20, 18, 17], // K
    [16, 16, 16, 16, 16, 16, 31], // L
    [17, 27, 21, 21, 17, 17, 17], // M
    [17, 25, 25, 21, 19, 19, 17], // N
    [30, 17, 17, 30, 16, 16, 16], // P
    [14, 17, 17, 17, 21, 18, 13], // Q
    [30, 17, 17, 30, 20, 18, 17], // R
    [15, 16, 16, 14, 1, 1, 30],   // S
    [31, 4, 4, 4, 4, 4, 4],       // T
    [17, 17, 17, 17, 17, 17, 14], // U
    [17, 17, 17, 17, 17, 10, 4],  // V
    [17, 17, 17, 21, 21, 27, 17], // W
    [17, 17, 10, 4, 10, 17, 17],  // X
    [17, 17, 10, 4, 4, 4, 4],     // Y
    [31, 1, 2, 4, 8, 16, 31],     // Z
    [4, 12, 4, 4, 4, 4, 14],      // 1
    [30, 1, 1, 14, 1, 1, 30],     // 3
    [2, 6, 10, 18, 31, 2, 2],     // 4
    [31, 1, 2, 4, 8, 8, 8],       // 7
    [14, 17, 17, 15, 1, 1, 14],   // 9
];

const HEIGHT: usize = 48;
const LETTER_SPACING: usize = 22;
/// `BITMAPFILEHEADER`, `BITMAPINFOHEADER` and two palette entries.
const PIXEL_OFFSET: usize = 62;

/// A captcha: its text and its image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captcha {
    pub text: String,
    /// A BMP file.
    pub image: Vec<u8>,
}

impl Captcha {
    /// `ReGenerateCaptcha`: `letters` letters (1 to 6), so the image stays
    /// within the 10 to 150 pixels wide a peer accepts.
    pub fn generate<R: Rng + ?Sized>(letters: usize, rng: &mut R) -> Captcha {
        let mut r16 = || usize::from(rng.gen::<u16>());
        let count = letters.clamp(1, 6);
        let width = 8 + count * LETTER_SPACING;
        let stride = width.div_ceil(32) * 4;
        let mut image = vec![0u8; PIXEL_OFFSET + stride * HEIGHT];
        let put32 = |image: &mut Vec<u8>, at: usize, v: usize| {
            image[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
        };
        image[0] = b'B';
        image[1] = b'M';
        let size = image.len();
        put32(&mut image, 2, size);
        put32(&mut image, 10, PIXEL_OFFSET);
        put32(&mut image, 14, 40);
        put32(&mut image, 18, width);
        put32(&mut image, 22, HEIGHT); // bottom-up rows
        image[26] = 1; // one plane
        image[28] = 1; // one bit a pixel, uncompressed
        put32(&mut image, 34, stride * HEIGHT);
        put32(&mut image, 46, 2);
        // White background (the first entry), black foreground.
        image[54] = 255;
        image[55] = 255;
        image[56] = 255;

        let mut text = String::new();
        for letter in 0..count {
            let index = r16() % ALPHABET.len();
            text.push(char::from(ALPHABET[index]));
            let scale_x = 2.6 + (r16() % 101) as f64 * 0.004;
            let scale_y = 3.0 + (r16() % 101) as f64 * 0.006;
            let center_x = 15 + (letter * LETTER_SPACING) as i64;
            let center_y = 24 + (r16() % 5) as i64 - 2;
            let angle = ((r16() % 21) as f64 - 10.0) * std::f64::consts::PI / 180.0;
            let shear = ((r16() % 21) as f64 - 10.0) / 100.0;
            let (sine, cosine) = angle.sin_cos();
            // Each glyph in its own cell; destination pixels are mapped
            // back so enlarged and rotated strokes have no holes.
            for y in 0..HEIGHT {
                for x in 4 + letter * LETTER_SPACING..4 + (letter + 1) * LETTER_SPACING {
                    let dx = x as f64 - center_x as f64;
                    let dy = y as f64 - center_y as f64;
                    let column = ((dx * cosine + dy * sine - shear * (-dx * sine + dy * cosine))
                        / scale_x
                        + 2.5)
                        .floor() as i64;
                    let row = ((-dx * sine + dy * cosine) / scale_y + 3.5).floor() as i64;
                    if (0..5).contains(&column)
                        && (0..7).contains(&row)
                        && GLYPHS[index][row as usize] & (1 << (4 - column)) != 0
                    {
                        image[PIXEL_OFFSET + (HEIGHT - 1 - y) * stride + x / 8] |= 0x80 >> (x % 8);
                    }
                }
            }
        }
        // Light noise that does not hide the letters' strokes.
        for _ in 0..width * HEIGHT / 128 {
            let x = r16() % width;
            let y = r16() % HEIGHT;
            image[PIXEL_OFFSET + y * stride + x / 8] |= 0x80 >> (x % 8);
        }
        Captcha { text, image }
    }
}

/// `MatchesChatCaptchaAnswer`: case ignored, text before the answer
/// allowed, and 2, 5, 6 and 8 taken for Z, S, G and B.
pub fn matches_answer(challenge: &str, answer: &str) -> bool {
    let canonical = |c: char| match c {
        '2' => 'Z',
        '5' => 'S',
        '6' => 'G',
        '8' => 'B',
        c => c,
    };
    let expected: Vec<char> = challenge.to_uppercase().chars().collect();
    let supplied: Vec<char> = answer.trim_end().to_uppercase().chars().collect();
    if expected.is_empty() || supplied.len() < expected.len() {
        return false;
    }
    let tail = &supplied[supplied.len() - expected.len()..];
    tail.iter()
        .zip(&expected)
        .all(|(&s, &e)| canonical(s) == canonical(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn a_captcha_is_a_one_bit_bmp_of_its_letters() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        let c = Captcha::generate(4, &mut rng);
        assert_eq!(c.text.len(), 4);
        assert!(c.text.bytes().all(|b| ALPHABET.contains(&b)));
        let i = &c.image;
        assert_eq!(&i[..2], b"BM");
        let u32_at = |at: usize| u32::from_le_bytes(i[at..at + 4].try_into().unwrap());
        assert_eq!(u32_at(2) as usize, i.len());
        assert_eq!(u32_at(18), 96, "8 + 4 × 22 wide");
        assert_eq!(u32_at(22), 48);
        assert_eq!(i[28], 1, "one bit a pixel");
        assert_eq!(i.len(), 62 + 12 * 48);
        assert!(i[62..].iter().any(|&b| b != 0), "something drawn");
        assert_eq!(Captcha::generate(9, &mut rng).text.len(), 6, "at most 6");
    }

    #[test]
    fn answers_are_matched_as_amule_matches_them() {
        assert!(matches_answer("ABZS", "abzs"));
        assert!(matches_answer("ABZS", "the answer is AB25 "));
        assert!(matches_answer("AB2S", "ABZS"));
        assert!(!matches_answer("ABZS", "ABZ"));
        assert!(!matches_answer("ABZS", "ABZT"));
        assert!(!matches_answer("", "anything"));
    }
}
