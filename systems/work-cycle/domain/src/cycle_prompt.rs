//! Public edition input grammar. Historical profiles describe stored evidence only.

/// Starts a new cycle in this edition.
pub const START: &str = "job_cycle start)";
/// Answers the current Stage 3 plan decision.
pub const CONTINUE: &str = "job_cycle continue)";
/// Requests a manual runtime handoff.
pub const RECOVER: &str = "job_cycle restart)";
/// Requests user termination.
pub const END: &str = "job_cycle end)";

/// The four public control operations, in profile order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// New cycle admission.
    Start,
    /// Stage 3 approval or correction.
    Continue,
    /// Manual session handoff.
    Recover,
    /// User termination.
    End,
}

/// Syntactic intent only; cycle state and exact user authority are checked separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// Ordinary content, including quoted or embedded command examples.
    Plain,
    /// One command at the start of the first nonblank line.
    Command(Action),
    /// Different commands occur on that command line.
    Ambiguous,
}

/// One edition grammar; recognizing text alone never establishes authority.
#[derive(Clone, Copy)]
pub struct PromptMarkers([&'static str; 4]);

impl PromptMarkers {
    /// Returns this profile's literal spelling without granting execution authority.
    pub const fn marker(self, action: Action) -> &'static str {
        self.0[action as usize]
    }

    /// Parses a new input without interpreting later lines of supplied content as commands.
    pub fn input(self, prompt: &str) -> Input {
        let Some(line) = prompt.lines().map(str::trim).find(|line| !line.is_empty()) else {
            return Input::Plain;
        };
        let actions = [Action::Start, Action::Continue, Action::Recover, Action::End];
        let Some(index) = self.0.iter().position(|marker| line.starts_with(marker)) else {
            return Input::Plain;
        };
        if self.0.iter().enumerate().any(|(other, marker)| other != index && line.contains(marker)) {
            Input::Ambiguous
        } else {
            Input::Command(actions[index])
        }
    }

    /// Matches one new command, with optional prose after it on the first nonblank line.
    pub fn only(self, prompt: &str, action: Action) -> bool {
        self.input(prompt) == Input::Command(action)
    }

    /// Reads already stored evidence under either current or historical input rules.
    /// Callers must first establish the stored record's exact identity and lineage.
    pub fn stored_only(self, prompt: &str, action: Action) -> bool {
        let index = action as usize;
        self.only(prompt, action) || (prompt.contains(self.0[index])
            && self.0.iter().enumerate().all(|(other, marker)| {
                other == index || !prompt.contains(marker)
            }))
    }

    /// Is ordinary new input, rather than a command or an ambiguous command line.
    pub fn plain(self, prompt: &str) -> bool {
        self.input(prompt) == Input::Plain
    }

    /// Suggests syntax help without treating a typo or misplaced marker as authority.
    /// Only the first content line is considered; quoted reports remain ordinary data.
    pub fn needs_guidance(self, prompt: &str) -> bool {
        if !self.plain(prompt) {
            return false;
        }
        let Some(line) = prompt.lines().map(str::trim).find(|line| !line.is_empty()) else {
            return false;
        };
        if line.starts_with(['`', '>', '{', '[', '<', '#', '"', '\'']) {
            return false;
        }
        if self.0.iter().any(|marker| line.contains(marker)) {
            return true;
        }
        // Published spellings are suggestions only, including when this edition differs.
        [self].into_iter().chain(STORED_PROFILES).any(|profile| {
            profile.0.iter().any(|marker| near_command_prefix(line, marker))
        })
    }

    /// Reads an already stored ordinary prompt without reinterpreting its original action.
    pub fn stored_plain(self, prompt: &str) -> bool {
        self.plain(prompt) || self.0.iter().all(|marker| !prompt.contains(marker))
    }
}

fn near_command_prefix(line: &str, marker: &str) -> bool {
    let expected: Vec<char> = marker.to_lowercase().chars().collect();
    let actual: Vec<char> = line.chars().take(expected.len() + 3)
        .flat_map(char::to_lowercase).collect();
    let mut previous: Vec<usize> = (0..=expected.len()).collect();
    for (index, character) in actual.iter().enumerate().take(expected.len() + 2) {
        let mut current = vec![index + 1];
        for (column, target) in expected.iter().enumerate() {
            current.push((previous[column] + usize::from(character != target))
                .min(previous[column + 1] + 1).min(current[column] + 1));
        }
        let boundary = actual.get(index + 1).is_none_or(|next| next.is_whitespace())
            || *character == ')';
        if boundary && index + 3 >= expected.len() && current[expected.len()] <= 2 {
            return true;
        }
        previous = current;
    }
    false
}

/// Grammar used at every new user-input boundary.
pub const CURRENT: PromptMarkers = PromptMarkers([START, CONTINUE, RECOVER, END]);

/// Published wire formats. These bytes are evidence, never edition translations.
pub const STORED_PROFILES: [PromptMarkers; 3] = [
    PromptMarkers(["1작업싸이클 시작)", "1작업싸이클 계속)", "1작업싸이클 복구)", "1작업싸이클 종료)"]),
    PromptMarkers(["작업_시작)", "작업_계속)", "작업_복구)", "작업_종료)"]),
    PromptMarkers(["job_cycle start)", "job_cycle continue)", "job_cycle restart)", "job_cycle end)"]),
];

/// Display only: remove one leading stored start command, never an embedded example.
/// The caller owns evidence identity/lineage. This does not admit historical commands.
pub fn stored_task_description(prompt: &str) -> String {
    let leading = prompt.trim_start();
    let task = [CURRENT].into_iter().chain(STORED_PROFILES)
        .find_map(|profile| leading.strip_prefix(profile.marker(Action::Start)))
        .unwrap_or(prompt);
    let normalized = task.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() { return "최초 시작 입력에 작업 설명 없음".into(); }
    let mut characters = normalized.chars();
    let mut concise: String = characters.by_ref().take(160).collect();
    if characters.next().is_some() { concise.push('…'); }
    concise
}
