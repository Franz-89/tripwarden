//! Reads a window as a screen reader does: `cargo run -p tripwarden-ui --example reader --
//! <process id> [<seconds>]` prints what is in the window of that process and then, for that time,
//! what it says and where the keyboard goes.

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    windows_only::main()
}

#[cfg(windows)]
mod windows_only {
    use std::{env, error::Error, thread, time::Duration};
    use windows::Win32::{
        Foundation::HWND,
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        },
        UI::Accessibility::*,
    };
    use windows_core::{BSTR, Ref, Result, implement};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowExW, GetWindowThreadProcessId, IsWindowVisible,
    };

    pub fn main() -> std::result::Result<(), Box<dyn Error>> {
        let mut words = env::args().skip(1);
        let process = words
            .next()
            .ok_or("usage: reader <process id> [<seconds>]")?;
        let window = window_of(process.parse()?).ok_or("no window")?;
        let seconds = words.next().map_or(Ok(0), |word| word.parse())?;
        // SAFETY: The thread stays in this apartment; the elements are live or say that they are
        // not, and the client keeps the handlers.
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
            let client: IUIAutomation5 =
                CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER)?;
            let window = client.ElementFromHandle(window)?;
            if seconds > 0 {
                let ear: IUIAutomationNotificationEventHandler = Ear.into();
                client.AddNotificationEventHandler(&window, TreeScope_Subtree, None, &ear)?;
                let eye: IUIAutomationFocusChangedEventHandler = Ear.into();
                client.AddFocusChangedEventHandler(None, &eye)?;
            }
            println!("{}", describe(&window)?);
            let walker = client.RawViewWalker()?;
            let mut waiting: Vec<_> = walker
                .GetFirstChildElement(&window)
                .ok()
                .map(|first| (1, first))
                .into_iter()
                .collect();
            while let Some((depth, element)) = waiting.pop() {
                println!("{}{}", "  ".repeat(depth), describe(&element)?);
                let next = walker.GetNextSiblingElement(&element).ok();
                waiting.extend(next.map(|next| (depth, next)));
                let inside = walker.GetFirstChildElement(&element).ok();
                waiting.extend(inside.map(|inside| (depth + 1, inside)));
            }
        }
        thread::sleep(Duration::from_secs(seconds));
        Ok(())
    }

    fn window_of(process: u32) -> Option<HWND> {
        let mut window = std::ptr::null_mut();
        loop {
            // SAFETY: Null stands for every parent, class and title, and the output is writable.
            unsafe {
                window = FindWindowExW(
                    std::ptr::null_mut(),
                    window,
                    std::ptr::null(),
                    std::ptr::null(),
                );
                if window.is_null() {
                    return None;
                }
                let mut owner = 0;
                GetWindowThreadProcessId(window, &mut owner);
                if owner == process && IsWindowVisible(window) != 0 {
                    return Some(HWND(window));
                }
            }
        }
    }

    fn describe(element: &IUIAutomationElement) -> Result<String> {
        // SAFETY: The element is live, or says that it is not.
        unsafe {
            let text = |text: BSTR| String::from_utf16_lossy(&text);
            let mut line = format!(
                "{} {:?}",
                text(element.CurrentLocalizedControlType()?),
                text(element.CurrentName()?)
            );
            let help = text(element.CurrentHelpText()?);
            if !help.is_empty() {
                line += &format!(" help {help:?}");
            }
            for (said, word) in [
                (!element.CurrentIsEnabled()?.as_bool(), " off"),
                (element.CurrentHasKeyboardFocus()?.as_bool(), " keyboard"),
                (element.CurrentIsOffscreen()?.as_bool(), " not in sight"),
            ] {
                if said {
                    line += word;
                }
            }
            let rect = element.CurrentBoundingRectangle()?;
            line += &format!(" {},{}-{},{}", rect.left, rect.top, rect.right, rect.bottom);
            Ok(line)
        }
    }

    #[implement(
        IUIAutomationNotificationEventHandler,
        IUIAutomationFocusChangedEventHandler
    )]
    struct Ear;

    impl IUIAutomationNotificationEventHandler_Impl for Ear_Impl {
        fn HandleNotificationEvent(
            &self,
            _: Ref<IUIAutomationElement>,
            _: NotificationKind,
            _: NotificationProcessing,
            text: &BSTR,
            _: &BSTR,
        ) -> Result<()> {
            println!("SAYS {:?}", String::from_utf16_lossy(text));
            Ok(())
        }
    }

    impl IUIAutomationFocusChangedEventHandler_Impl for Ear_Impl {
        fn HandleFocusChangedEvent(&self, element: Ref<IUIAutomationElement>) -> Result<()> {
            // Of this window only: the rest of the screen is nobody's business.
            if let Some(element) = element.as_ref()
                // SAFETY: The element is live, or says that it is not.
                && unsafe { element.CurrentProcessId() }.is_ok_and(is_asked_for)
            {
                println!("KEYBOARD {}", describe(element)?);
            }
            Ok(())
        }
    }

    fn is_asked_for(process: i32) -> bool {
        env::args().nth(1) == Some(process.to_string())
    }
}
