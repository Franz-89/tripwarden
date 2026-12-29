//! Writes the icon file of the program: `cargo run --release -p tripwarden-ui --example icon`.
//! With a folder it saves there a picture of every icon instead, small and enlarged.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
mod png;

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, path::PathBuf};
    let path = match std::env::args_os().nth(1) {
        Some(folder) => {
            let path = PathBuf::from(folder).join("icons.png");
            fs::write(&path, png::png(&sheet()))?;
            path
        }
        None => {
            let path = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/tripwarden.ico");
            fs::write(path, tripwarden_ui::artwork::icon_file())?;
            path.into()
        }
    };
    println!("{}", path.display());
    Ok(())
}

/// Every icon on the colours of the task bar: a row for each, first as it is and then enlarged.
#[cfg(windows)]
fn sheet() -> tripwarden_ui::Image {
    use tripwarden_ui::{
        Image,
        artwork::{Look, draw},
        view::Tone,
    };
    const ROW: usize = 270;
    const BARS: [u8; 3] = [0x10, 0xe6, 0xff];
    let looks = [
        Look::Program,
        Look::Tray(Tone::Good),
        Look::Tray(Tone::Attention),
        Look::Tray(Tone::Bad),
        Look::Tray(Tone::Off),
    ];
    let shown = [
        (16, 1),
        (20, 1),
        (24, 1),
        (32, 1),
        (48, 1),
        (16, 8),
        (20, 6),
        (24, 5),
        (32, 4),
        (256, 1),
    ];
    let half = shown
        .iter()
        .map(|(size, times)| size * times + 14)
        .sum::<u32>() as usize
        + 14;
    let (width, height) = (half * BARS.len(), ROW * looks.len());
    let mut rgb: Vec<u8> = (0..width * height)
        .flat_map(|at| [BARS[at % width / half]; 3])
        .collect();
    for (row, look) in looks.into_iter().enumerate() {
        for bar in 0..BARS.len() {
            let mut left = bar * half + 14;
            for (size, times) in shown {
                let pixels = draw(size, look);
                let (size, times) = (size as usize, times as usize);
                for at in 0..(size * times).pow(2) {
                    let (x, y) = (at % (size * times), at / (size * times));
                    let [r, g, b, a] = pixels[y / times * size + x / times];
                    let place = ((row * ROW + 7 + y) * width + left + x) * 3;
                    for (under, over) in rgb[place..].iter_mut().zip([r, g, b]) {
                        let (over, a) = (u32::from(over), u32::from(a));
                        *under = ((over * a + u32::from(*under) * (255 - a)) / 255) as u8;
                    }
                }
                left += size * times + 14;
            }
        }
    }
    Image {
        width: width as u32,
        height: height as u32,
        rgb,
    }
}
