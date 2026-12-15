//! Theme choice shared between the settings file and the GUI.
//!
//! The values stored in the INI (`system`, `light`, `dark`) and the labels
//! shown to the user live here; painting with them is the GUI's business
//! (the Windows GUI reads this choice and resolves it against the system
//! mode on every frame).

/// User-selectable theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeChoice {
    /// Follow the operating system setting.
    System,
    /// Always light.
    Light,
    /// Always dark.
    Dark,
}

impl ThemeChoice {
    /// Parses a theme name from the settings file. (Named `parse`, not
    /// `from_str`: it is not the `FromStr` trait.)
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> ThemeChoice {
        match s {
            "light" => ThemeChoice::Light,
            "dark" => ThemeChoice::Dark,
            _ => ThemeChoice::System,
        }
    }

    /// Name stored in the settings file.
    pub fn as_str(&self) -> &'static str {
        match self {
            ThemeChoice::System => "system",
            ThemeChoice::Light => "light",
            ThemeChoice::Dark => "dark",
        }
    }

}
