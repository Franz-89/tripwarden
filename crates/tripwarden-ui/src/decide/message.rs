//! An outcome for a message box, which has no scrollbar: what does not fit on the screen would be
//! lost together with the button.
use tripwarden_view::{Ended, Line, Outcome, Tone};

/// Rows of the box, and how many letters are taken to fit in one: Windows breaks longer lines.
const ROWS: usize = 15;
const ROW: usize = 70;
/// The most rows of one text, which a program may have chosen to be long.
const MOST: usize = 3;

/// What failed first, then what is not known, then the rest. A step is there whole or it is
/// counted at the end, but for the first one, of which there is what fits.
pub(super) fn short(outcome: &Outcome) -> String {
    let mut steps: Vec<_> = outcome.steps.iter().collect();
    steps.sort_by_key(|step| match step.tone {
        Tone::Bad => 0,
        Tone::Good => 2,
        Tone::Attention | Tone::Off => 1,
    });
    let notes = outcome.notes.iter();
    let mut said: Vec<_> = std::iter::once(&outcome.title)
        .chain(notes)
        .map(|text| cut(text))
        .collect();
    // The last row is for the count.
    let mut left = ROWS - 1;
    said.retain(|text| take(&mut left, text));
    let mut shown = 0;
    for step in &steps {
        let texts = texts(step);
        let whole = texts.iter().map(|text| rows(text)).sum::<usize>() <= left;
        if !whole && shown > 0 {
            break;
        }
        said.extend(texts.into_iter().take_while(|text| take(&mut left, text)));
        shown += 1;
        if !whole {
            break;
        }
    }
    if shown < steps.len() {
        said.push(format!("… +{}", steps.len() - shown));
    }
    said.join("\n")
}

fn texts(step: &Ended) -> Vec<String> {
    let line = |Line { label, value }: &Line| cut(&format!("{label}: {value}"));
    let first = [cut(&step.what), cut(&step.ended)];
    first
        .into_iter()
        .chain(step.lines.iter().map(line))
        .collect()
}

fn rows(text: &str) -> usize {
    text.chars().count().div_ceil(ROW).max(1)
}

fn take(left: &mut usize, text: &str) -> bool {
    let rest = left.checked_sub(rows(text));
    *left = rest.unwrap_or(*left);
    rest.is_some()
}

/// Without its middle when it is too long: the end of a path is the name of the file.
fn cut(text: &str) -> String {
    let letters: Vec<char> = text.chars().collect();
    let most = ROW * MOST;
    if letters.len() <= most {
        return text.into();
    }
    let (start, end) = (most / 2, letters.len() - (most / 2 - 1));
    letters[..start]
        .iter()
        .chain(&['…'])
        .chain(&letters[end..])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(tone: Tone, name: &str) -> Ended {
        Ended {
            tone,
            what: format!("Move {name}"),
            lines: vec![Line {
                label: "File".into(),
                value: format!(r"C:\Users\user\{name}"),
            }],
            ended: format!("{tone:?}"),
        }
    }

    fn outcome(steps: Vec<Ended>) -> Outcome {
        Outcome {
            tone: Tone::Attention,
            title: "Not all was done".into(),
            steps,
            notes: vec!["Look at the history.".into()],
        }
    }

    #[test]
    fn a_short_one_is_whole() {
        let text = short(&outcome(vec![
            step(Tone::Good, "a.exe"),
            step(Tone::Attention, "b.exe"),
            step(Tone::Bad, "c.exe"),
        ]));
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 11);
        assert_eq!(
            lines[..3],
            ["Not all was done", "Look at the history.", "Move c.exe"]
        );
        assert_eq!((lines[5], lines[8]), ("Move b.exe", "Move a.exe"));
        assert!(!text.contains('…'));
    }

    #[test]
    fn a_long_one_fits_and_says_how_much_is_not_there() {
        let mut steps: Vec<_> = (0..40).map(|_| step(Tone::Good, "good.exe")).collect();
        steps.push(step(Tone::Attention, "unknown.exe"));
        steps.push(step(Tone::Bad, "failed.exe"));
        let text = short(&outcome(steps));
        let at = |name| text.find(name).unwrap();
        assert!(at("failed.exe") < at("unknown.exe") && at("unknown.exe") < at("good.exe"));
        assert!(text.ends_with("\n… +38"), "{text}");
        assert!(text.lines().map(rows).sum::<usize>() <= ROWS);
    }

    #[test]
    fn a_name_without_end_leaves_room_for_the_rest() {
        let long = format!("{}.exe", "\u{1f980}long ".repeat(5000));
        let mut many = outcome(vec![step(Tone::Bad, &long), step(Tone::Bad, &long)]);
        many.steps[0].lines = vec![many.steps[0].lines[0].clone(); 30];
        let text = short(&many);
        assert!(
            text.contains("long .exe") && text.ends_with("… +1"),
            "{text}"
        );
        assert!(text.lines().map(rows).sum::<usize>() <= ROWS);
    }
}
