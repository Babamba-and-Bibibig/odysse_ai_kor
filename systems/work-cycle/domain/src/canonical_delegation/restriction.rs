//! Effects a user may withdraw from the current assignment. These never grant authority.

/// Provider-neutral scope of an explicit reduction in the user's authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RestrictedEffect {
    /// Starting another program or supplying new input that can cause another effect.
    Execution,
    /// Requesting host or operating-system permission.
    PermissionRequest,
    /// Interacting with a graphical application.
    GuiInteraction,
    /// Editing project material, independently of execution permission.
    ProductWrite,
}

impl RestrictedEffect {
    /// Stable names stored in the versioned restriction record.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Execution => "execution",
            Self::PermissionRequest => "permission-request",
            Self::GuiInteraction => "gui-interaction",
            Self::ProductWrite => "product-write",
        }
    }

    /// Unknown scopes cannot silently become an unrestricted request.
    pub fn parse(name: &str) -> Result<Self, &'static str> {
        match name {
            "execution" => Ok(Self::Execution),
            "permission-request" => Ok(Self::PermissionRequest),
            "gui-interaction" => Ok(Self::GuiInteraction),
            "product-write" => Ok(Self::ProductWrite),
            _ => Err("unknown withdrawn effect"),
        }
    }

    /// An opaque program can request permissions or interact with the GUI internally.
    #[must_use]
    pub const fn requires_execution_hold(self) -> bool {
        matches!(self, Self::Execution | Self::PermissionRequest | Self::GuiInteraction)
    }
}
