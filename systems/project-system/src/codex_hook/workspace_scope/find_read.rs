//! Maintenance-only recognition of find listings. Patterns are data, never search roots.
use super::Word;

/// Keep the starting paths even for commands which cannot be classified as reads.
/// A bare directory (e.g. "project") is a target too.
pub(super) fn split(mut args: &[Word]) -> (&[Word], &[Word]) {
    while let Some((flag, rest)) = args.split_first() {
        match flag.value.as_str() {
            "-P" | "-H" | "-L" => args = rest,
            "--" => {
                args = rest;
                break;
            }
            _ => break,
        }
    }
    let count = args
        .iter()
        .take_while(|arg| {
            !arg.value.starts_with('-') && !matches!(arg.value.as_str(), "!" | "(" | ")")
        })
        .count();
    args.split_at(count)
}

/// For a non-listing, these actions can change or execute files below a root
/// without spelling out their paths. This check never grants read access.
pub(super) fn acts_on_matches(expression: &[Word]) -> bool {
    expression.iter().any(|word| {
        matches!(word.value.as_str(), "-delete" | "-exec" | "-execdir" | "-ok" | "-okdir")
    })
}

/// Accept only complete expressions with known arity. In particular, a pattern
/// can itself look like an option. Never infer safety from a list of bad flags.
pub(super) fn listing(expression: &[Word]) -> bool {
    let mut args = expression.iter().map(|word| word.value.as_str());
    let mut depth = 0;
    let mut complete = false;
    while let Some(arg) = args.next() {
        match arg {
            "(" => {
                depth += 1;
                complete = false;
                continue;
            }
            ")" if depth > 0 && complete => {
                depth -= 1;
                continue;
            }
            "!" | "-not" => {
                complete = false;
                continue;
            }
            "-and" | "-a" | "-or" | "-o" if complete => {
                complete = false;
                continue;
            }
            "-name" | "-iname" | "-path" | "-ipath" | "-wholename" | "-iwholename" | "-regex"
            | "-iregex" | "-lname" | "-ilname" => {
                if args.next().is_none() {
                    return false;
                }
            }
            "-mindepth" | "-maxdepth" => {
                if !args
                    .next()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    return false;
                }
            }
            "-type" => {
                if !matches!(args.next(), Some("b" | "c" | "d" | "f" | "l" | "p" | "s")) {
                    return false;
                }
            }
            "-print" | "-print0" | "-prune" | "-empty" | "-xdev" | "-mount" => {}
            _ => return false,
        }
        complete = true;
    }
    expression.is_empty() || (depth == 0 && complete)
}
