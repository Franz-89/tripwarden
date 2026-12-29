use crate::{
    gfx::Graphics,
    image::Image,
    metrics::Dpi,
    screen::{Layout, State},
    theme::Theme,
    view::ScreenView,
};
use windows_core::Result;

/// One picture of the screen: what, how large, in which colours.
pub struct Scene<'a> {
    pub view: &'a ScreenView,
    /// In physical pixels, as a window reports it.
    pub size: (u32, u32),
    pub dpi: Dpi,
    pub theme: Theme,
    pub state: State,
}

/// Draws the screen in memory, with no window.
pub struct Painter {
    gfx: Graphics,
}

impl Painter {
    pub fn new() -> Result<Self> {
        Ok(Self {
            gfx: Graphics::new((1, 1), Dpi::new(0))?,
        })
    }

    pub fn draw(&mut self, scene: &Scene<'_>) -> Result<Image> {
        self.gfx.resize(scene.size, scene.dpi)?;
        let scale = scene.dpi.scale();
        let layout = Layout::new(
            scene.view,
            scene.size.0 as f32 / scale,
            scene.size.1 as f32 / scale,
            &mut self.gfx,
        )?;
        self.gfx.frame(&scene.theme, |gfx| {
            layout.paint(gfx, &scene.theme, &scene.state)
        })?;
        Ok(self.gfx.image())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{screen::tests::screen, theme::Color};

    fn scene(view: &ScreenView, dpi: u32, dark: bool, scroll: f32) -> Scene<'_> {
        Scene {
            view,
            size: (640 * dpi / 96, 400 * dpi / 96),
            dpi: Dpi::new(dpi),
            theme: Theme::new(dark, Color::rgb(0x0067c0)),
            state: State {
                scroll,
                ..State::default()
            },
        }
    }

    #[test]
    fn nothing_is_left_of_the_picture_before() {
        let view = screen("setup.exe");
        let mut painter = Painter::new().unwrap();
        for dpi in [96, 144, 192, 96] {
            for (dark, scroll) in [(false, 0.0), (true, 90.3), (true, f32::MAX)] {
                let scene = scene(&view, dpi, dark, scroll);
                let image = painter.draw(&scene).unwrap();
                assert_eq!((image.width, image.height), scene.size);
                assert_eq!(image.rgb.len() as u32, image.width * image.height * 3);
                assert!(image == Painter::new().unwrap().draw(&scene).unwrap());
            }
        }
    }

    #[test]
    fn hostile_text_and_no_room_are_only_pictures() {
        let names = [
            "\u{202e}\u{0}\u{200b}\u{feff}\r\n\t".repeat(50),
            "e\u{301}\u{302}\u{303}".repeat(500),
            "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f466}".repeat(500),
        ];
        let mut painter = Painter::new().unwrap();
        for name in names {
            let view = screen(&name);
            for size in [(0, 0), (1, 1), (30, 700), (640, 20), (640, 400)] {
                let scene = Scene {
                    size,
                    ..scene(&view, 144, true, 50.0)
                };
                painter.draw(&scene).unwrap();
            }
        }
    }
}
