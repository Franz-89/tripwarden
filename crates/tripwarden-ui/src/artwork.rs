//! A shield with a wire stretched across it: the icon of the program and the four beside the clock.
//!
//! It is drawn on a grid of 16 by 16 whose edges fall on whole pixels at every size. The colours
//! stand out on a dark and on a light task bar, and each state has its own shape.
use crate::view::Tone;

/// Pixels on a side of the pictures inside the icon file.
pub const SIZES: [u32; 6] = [16, 20, 24, 32, 48, 256];
/// Points looked at along each side of a pixel.
const FINE: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Program,
    Tray(Tone),
}

type Rgb = [u8; 3];
const WHITE: Rgb = [0xff; 3];

impl Look {
    fn color(self) -> Rgb {
        match self {
            Self::Program => [0x1b, 0x7f, 0x8c],
            Self::Tray(Tone::Good) => [0x2a, 0x90, 0x60],
            Self::Tray(Tone::Attention) => [0xbc, 0x70, 0x00],
            Self::Tray(Tone::Bad) => [0xd1, 0x34, 0x38],
            Self::Tray(Tone::Off) => [0x80, 0x80, 0x80],
        }
    }
}

/// Lengths of the grid in pixels, never less than one.
struct Grid {
    unit: f32,
}

impl Grid {
    fn snap(&self, length: f32) -> f32 {
        (length * self.unit).round().max(1.0)
    }
}

/// Inside a shield `inset` pixels smaller than the whole one.
fn shield(grid: &Grid, x: f32, y: f32, inset: f32) -> bool {
    let middle = 8.0 * grid.unit;
    let half = middle - grid.snap(2.0) - inset;
    let top = grid.snap(1.0) + inset;
    let shoulder = 7.0 * grid.unit;
    // The point at the bottom is sharp, so there the same border takes more height.
    let bottom = 15.5 * grid.unit - inset * 1.5;
    if y < top || y > bottom {
        return false;
    }
    let down = ((y - shoulder) / (bottom - shoulder)).max(0.0);
    let reach = half * (1.0 - down * down);
    let (across, corner) = ((x - middle).abs(), (1.5 * grid.unit - inset).max(0.0));
    let (dx, dy) = (across - (half - corner), top + corner - y);
    across <= reach && (dx <= 0.0 || dy <= 0.0 || dx * dx + dy * dy <= corner * corner)
}

/// The colour at one point, in pixels.
fn point(grid: &Grid, look: Look, x: f32, y: f32) -> Option<Rgb> {
    let middle = 8.0 * grid.unit;
    let across = (x - middle).abs();
    let color = look.color();
    let inside = shield(grid, x, y, 0.0);
    let mark = match look {
        Look::Program | Look::Tray(Tone::Good) => {
            let (top, thick) = (grid.snap(6.0), grid.snap(1.5));
            let wire = y >= top && y < top + thick;
            // What holds the two ends.
            let post =
                across >= middle - grid.snap(1.0) && y >= top - thick && y < top + 2.0 * thick;
            if (wire || post) && !inside {
                return Some(color);
            }
            wire
        }
        Look::Tray(Tone::Attention) => {
            let thin = across <= grid.snap(1.0);
            let bar = y >= grid.snap(3.0) && y < grid.snap(8.0);
            let dot = y >= grid.snap(9.0) && y < grid.snap(11.0);
            thin && (bar || dot)
        }
        Look::Tray(Tone::Bad) => {
            let down = (y - grid.snap(7.0)).abs();
            (across - down).abs() <= 1.2 * grid.unit && across.max(down) <= grid.snap(3.0)
        }
        Look::Tray(Tone::Off) => {
            let hollow = shield(grid, x, y, grid.snap(1.5));
            return (inside && !hollow).then_some(color);
        }
    };
    inside.then_some(if mark { WHITE } else { color })
}

/// Rows from the top, each pixel as red, green, blue and opacity.
pub fn draw(size: u32, look: Look) -> Vec<[u8; 4]> {
    let grid = Grid {
        unit: size as f32 / 16.0,
    };
    let at = |pixel: u32, step: u32| pixel as f32 + (step as f32 + 0.5) / FINE as f32;
    let mut pixels = Vec::with_capacity((size * size) as usize);
    for y in 0..size {
        for x in 0..size {
            let (mut sum, mut seen) = ([0_u32; 3], 0_u32);
            for step in 0..FINE * FINE {
                let (x, y) = (at(x, step % FINE), at(y, step / FINE));
                if let Some(color) = point(&grid, look, x, y) {
                    seen += 1;
                    for (sum, channel) in sum.iter_mut().zip(color) {
                        *sum += u32::from(channel);
                    }
                }
            }
            let [r, g, b] = sum.map(|sum| (sum / seen.max(1)) as u8);
            pixels.push([r, g, b, (seen * 255 / (FINE * FINE)) as u8]);
        }
    }
    pixels
}

/// The picture as it is inside an icon file, which is also how Windows wants it in memory.
pub(crate) fn encoded(size: u32, look: Look) -> Vec<u8> {
    let mask = size.div_ceil(32) * 4 * size;
    let mut bytes = Vec::with_capacity((40 + size * size * 4 + mask) as usize);
    // A BITMAPINFOHEADER; the height counts the mask too.
    for field in [40, size, size * 2, 1 | 32 << 16, 0, 0, 0, 0, 0, 0] {
        bytes.extend(field.to_le_bytes());
    }
    for row in draw(size, look).chunks_exact(size.max(1) as usize).rev() {
        bytes.extend(row.iter().flat_map(|&[r, g, b, a]| [b, g, r, a]));
    }
    // Nothing is masked: the opacity says it all.
    bytes.resize(bytes.len() + mask as usize, 0);
    bytes
}

/// The icon file of the program.
pub fn icon_file() -> Vec<u8> {
    let pictures = SIZES.map(|size| (size, encoded(size, Look::Program)));
    let mut file = vec![0, 0, 1, 0, SIZES.len() as u8, 0];
    let mut start = file.len() + 16 * SIZES.len();
    for (size, picture) in &pictures {
        // 256 does not fit in a byte: it is written as 0.
        let side = *size as u8;
        file.extend([side, side, 0, 0, 1, 0, 32, 0]);
        file.extend((picture.len() as u32).to_le_bytes());
        file.extend((start as u32).to_le_bytes());
        start += picture.len();
    }
    file.extend(pictures.into_iter().flat_map(|(_, picture)| picture));
    file
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Color;

    const TONES: [Tone; 4] = [Tone::Good, Tone::Attention, Tone::Bad, Tone::Off];
    /// The task bar of Windows 10 and 11, dark and light.
    const BARS: [u32; 4] = [0x101010, 0x202020, 0xe6e6e6, 0xf3f3f3];

    #[test]
    fn the_file_in_the_repository_is_this_drawing() {
        // Made by `cargo run --release -p tripwarden-ui --example icon`.
        let file = include_bytes!("../assets/tripwarden.ico");
        assert!(icon_file() == file);
    }

    #[test]
    fn every_colour_stands_out_on_every_task_bar_and_under_its_mark() {
        for look in TONES.map(Look::Tray).into_iter().chain([Look::Program]) {
            let [r, g, b] = look.color().map(u32::from);
            let color = Color::rgb(r << 16 | g << 8 | b);
            for other in BARS.into_iter().chain([0xffffff]) {
                let ratio = color.contrast(Color::rgb(other));
                assert!(ratio >= 3.0, "{look:?} on {other:06x}: {ratio}");
            }
        }
    }

    /// Without colours: how light each pixel looks on a grey ground.
    fn grey(size: u32, tone: Tone) -> Vec<i32> {
        let look = Look::Tray(tone);
        let light = |[r, g, b, a]: [u8; 4]| {
            let mark = [r, g, b] == WHITE;
            i32::from(a) * if mark { 1 } else { -1 }
        };
        draw(size, look).into_iter().map(light).collect()
    }

    #[test]
    fn the_states_differ_in_shape_not_only_in_colour() {
        for size in [16, 20, 24, 32] {
            for (index, &one) in TONES.iter().enumerate() {
                for &other in &TONES[index + 1..] {
                    let pairs = grey(size, one).into_iter().zip(grey(size, other));
                    let apart = pairs.filter(|(a, b)| (a - b).abs() > 200).count();
                    let least = (size * size / 16) as usize;
                    assert!(apart >= least, "{one:?} {other:?} at {size}: {apart}");
                }
            }
        }
    }

    #[test]
    fn a_picture_has_the_size_that_windows_expects() {
        for size in SIZES {
            let bytes = encoded(size, Look::Program);
            let mask = size.div_ceil(32) * 4 * size;
            assert_eq!(bytes.len() as u32, 40 + size * size * 4 + mask);
        }
        assert!(draw(0, Look::Program).is_empty());
    }
}
