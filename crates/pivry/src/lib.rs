// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use error::Failure;
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

pub mod agent;
pub mod cli;
#[cfg(unix)]
pub mod control;
pub mod error;
pub mod logging;
#[cfg(unix)]
pub mod prompt;
#[cfg(unix)]
mod render;
#[cfg(unix)]
pub mod secure_input;
#[cfg(unix)]
pub mod tool;
#[cfg(unix)]
pub mod trust;

/// Keep processes of the same user from reading this one's memory.
#[cfg(target_os = "linux")]
pub fn deny_same_uid_inspection() -> std::io::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes an integer flag; zero disables dumpability.
    match unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(target_os = "macos")]
pub fn deny_same_uid_inspection() -> std::io::Result<()> {
    // SAFETY: PT_DENY_ATTACH operates on the calling process; the remaining
    // arguments are unused for this request.
    match unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn deny_same_uid_inspection() -> std::io::Result<()> {
    Ok(())
}

/// The environment pivry's paths depend on, read once.
#[derive(Debug, Default)]
struct Env {
    config_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    xdg_config: Option<PathBuf>,
    xdg_state: Option<PathBuf>,
    home: Option<PathBuf>,
}

/// The only reader of `PIVRY_CONFIG_DIR`, `PIVRY_STATE_DIR`, XDG and HOME.
fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| Env::snapshot(|name| std::env::var_os(name)))
}

impl Env {
    /// A relative `PIVRY_*_DIR` is made absolute against the cwd now.
    fn snapshot(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Self {
        let var = |name| var(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let absolute = |name| var(name).and_then(|dir| std::path::absolute(dir).ok());
        Self {
            config_dir: absolute("PIVRY_CONFIG_DIR"),
            state_dir: absolute("PIVRY_STATE_DIR"),
            xdg_config: var("XDG_CONFIG_HOME"),
            xdg_state: var("XDG_STATE_HOME"),
            home: var("HOME"),
        }
    }
}

/// Where `agent.toml` and `known_cards` are.
#[derive(Debug, PartialEq, Eq)]
pub struct Paths {
    pub config_file: PathBuf,
    pub known_cards: PathBuf,
}

/// The config file is `config` (from `--config`), else `agent.toml` in
/// `PIVRY_CONFIG_DIR`, else in `$XDG_CONFIG_HOME/pivry`. `known_cards` is
/// in `PIVRY_STATE_DIR`, else the config's `state_dir`, else
/// `$XDG_STATE_HOME/pivry`. A relative `state_dir` is relative to the
/// config's directory; a relative `XDG_*` is ignored. Only `state_dir` is
/// read from the config, so a missing config is fine and a broken one fails
/// only without `PIVRY_STATE_DIR`.
pub fn paths(config: Option<&Path>) -> Result<Paths, Failure> {
    paths_in(env(), config)
}

fn paths_in(env: &Env, config: Option<&Path>) -> Result<Paths, Failure> {
    let xdg = |dir: &Option<PathBuf>, fallback: &str| match (dir, &env.home) {
        (Some(dir), _) if dir.is_absolute() => Ok(dir.join("pivry")),
        (_, Some(home)) => Ok(home.join(fallback).join("pivry")),
        (_, None) => Err(Failure::from("HOME is not set")),
    };
    let config_file = match (config, &env.config_dir) {
        (Some(file), _) => file.to_owned(),
        (None, Some(dir)) => dir.join("agent.toml"),
        (None, None) => xdg(&env.xdg_config, ".config")?.join("agent.toml"),
    };
    let state = match &env.state_dir {
        Some(dir) => dir.clone(),
        None => match state_dir(&config_file)? {
            Some(dir) => expand(&dir, env.home.as_deref(), &config_file)?,
            None => xdg(&env.xdg_state, ".local/state")?,
        },
    };
    Ok(Paths {
        config_file,
        known_cards: state.join("known_cards"),
    })
}

/// `state_dir` from the config, read leniently: other keys are ignored.
fn state_dir(config: &Path) -> Result<Option<String>, Failure> {
    #[derive(serde::Deserialize)]
    struct StateDir {
        state_dir: Option<String>,
    }
    let text = match std::fs::read_to_string(config) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        text => text.map_err(|e| format!("agent.toml: cannot read: {e}"))?,
    };
    let parsed: StateDir = basic_toml::from_str(&text).map_err(|e| format!("agent.toml: {e}"))?;
    Ok(parsed.state_dir)
}

/// `~` and `~/…` are under HOME, and `~user` is not supported; a relative
/// path is relative to the directory holding `config`.
fn expand(dir: &str, home: Option<&Path>, config: &Path) -> Result<PathBuf, Failure> {
    let home = || home.ok_or_else(|| Failure::from("state_dir uses ~, but HOME is not set"));
    match dir.strip_prefix('~') {
        Some("") => Ok(home()?.to_owned()),
        Some(rest) if rest.starts_with('/') => Ok(home()?.join(&rest[1..])),
        Some(_) => Err("state_dir: ~user is not supported; use ~/ or an absolute path".into()),
        None => Ok(config.parent().unwrap_or(Path::new("")).join(dir)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_the_documented_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("agent.toml");
        let env = Env {
            xdg_config: Some("relative".into()),
            home: Some("/home/u".into()),
            ..Env::default()
        };
        let paths = |env: &Env, config| paths_in(env, config).map_err(|f| f.message);
        let expect = |config: &Path, known: &Path| {
            let (config_file, known_cards) = (config.to_owned(), known.to_owned());
            Ok(Paths {
                config_file,
                known_cards,
            })
        };
        // A relative XDG_* is ignored.
        let defaults = expect(
            "/home/u/.config/pivry/agent.toml".as_ref(),
            "/home/u/.local/state/pivry/known_cards".as_ref(),
        );
        assert_eq!(paths(&env, None), defaults);
        let env = Env {
            config_dir: Some(dir.path().into()),
            xdg_state: Some("/xdg".into()),
            ..env
        };
        let xdg = expect(&config, "/xdg/pivry/known_cards".as_ref());
        assert_eq!(paths(&env, None), xdg);
        // Only state_dir is read from the config.
        for (text, expected) in [
            (
                "state_dir = \"/cfg\"\ncontrol = 1",
                Ok("/cfg/known_cards".as_ref()),
            ),
            ("state_dir = \"~/s\"", Ok("/home/u/s/known_cards".as_ref())),
            ("state_dir = \"~\"", Ok("/home/u/known_cards".as_ref())),
            ("state_dir = \"~root/s\"", Err("~user is not supported")),
            // Relative to the config's directory.
            (
                "state_dir = \"../s\"",
                Ok(&*dir.path().join("../s/known_cards")),
            ),
            ("[[", Err("agent.toml")),
        ] {
            std::fs::write(&config, text).unwrap();
            let known = paths(&env, None).map(|p| p.known_cards);
            match expected {
                Ok(path) => assert_eq!(known, Ok(path.to_owned()), "{text}"),
                Err(error) => assert!(known.unwrap_err().contains(error), "{text}"),
            }
        }
        // The override needs no usable config (it is "[[" now); --config
        // wins over the dir.
        let env = Env {
            state_dir: Some("/env".into()),
            ..env
        };
        let overridden = expect(&config, "/env/known_cards".as_ref());
        assert_eq!(paths(&env, None), overridden);
        let other = Path::new("/other.toml");
        assert_eq!(paths(&env, Some(other)).unwrap().config_file, other);
        // Relative PIVRY_*_DIR values are made absolute when read.
        let cwd = std::env::current_dir().unwrap();
        let env = Env::snapshot(|name| name.starts_with("PIVRY").then(|| "rel".into()));
        assert_eq!(env.config_dir, Some(cwd.join("rel")));
        assert_eq!(env.state_dir, Some(cwd.join("rel")));
    }
}
