//! Idiomatic Rust port of `src/cli/CliParser.ts` supporting `XCmd`, `XUninPro`, and `XUnPro`.

use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CliBinaryName {
    XCmd,
    XUninPro,
    XUnPro,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanLevel {
    Safe,
    Moderate,
    Advanced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserId {
    Ie,
    Edge,
    Chrome,
    Firefox,
    Opera,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Txt,
    Html,
    Xls,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParsedCliCommand {
    XCmdHelp,
    XCmdList {
        match_pattern: String,
        show_install_path: bool,
        show_uninstall_command: bool,
        page_pause: bool,
    },
    XUninProHelp {
        binary: CliBinaryName,
    },
    StandardUninstall {
        binary: CliBinaryName,
        program_name: String,
        install_path: Option<String>,
        mode: ScanLevel,
        architecture: Option<&'static str>,
    },
    TracedUninstall {
        binary: CliBinaryName,
        log_name: String,
    },
    ExportList {
        binary: CliBinaryName,
        file_path: String,
        include_all: bool,
        include_traced: bool,
        format: ExportFormat,
    },
    WindowsApps {
        binary: CliBinaryName,
        app_names: Vec<String>,
    },
    BrowserExtensions {
        binary: CliBinaryName,
        extension_names: Vec<String>,
        browsers: Vec<BrowserId>,
        profile_name: Option<String>,
    },
    SilentUpdate {
        binary: CliBinaryName,
        silent: bool,
    },
    HunterMode {
        binary: CliBinaryName,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliParseError {
    pub error_code: i32,
    pub message: String,
    pub warning_hint: Option<String>,
}

impl CliParseError {
    fn new(error_code: i32, message: impl Into<String>) -> Self {
        Self {
            error_code,
            message: message.into(),
            warning_hint: None,
        }
    }

    fn with_hint(error_code: i32, message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self {
            error_code,
            message: message.into(),
            warning_hint: Some(hint.into()),
        }
    }
}

/// Windows-compatible command line tokenizer respecting double quotes (`"..."`)
/// without stripping Windows backslashes inside paths.
pub fn tokenize_cli_line(raw_line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut has_token = false;

    for ch in raw_line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
            has_token = true;
            continue;
        }
        if !in_quotes && ch.is_whitespace() {
            if has_token {
                tokens.push(std::mem::take(&mut current));
                has_token = false;
            }
            continue;
        }
        current.push(ch);
        has_token = true;
    }

    if has_token {
        tokens.push(current);
    }

    tokens
}

/// Converts a wildcard pattern containing `*` and `?` into a case-insensitive Regex.
pub fn wildcard_to_regex(pattern: &str) -> Result<Regex, regex::Error> {
    let mut regex_str = String::from("(?i)^");
    for ch in pattern.chars() {
        match ch {
            '*' => regex_str.push_str(".*"),
            '?' => regex_str.push('.'),
            '.' | '+' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' => {
                regex_str.push('\\');
                regex_str.push(ch);
            }
            other => regex_str.push(other),
        }
    }
    regex_str.push('$');
    Regex::new(&regex_str)
}

fn normalize_binary(token: &str) -> Option<CliBinaryName> {
    let lower = token.to_lowercase();
    let cleaned = lower.strip_suffix(".exe").unwrap_or(&lower);
    match cleaned {
        "xcmd" => Some(CliBinaryName::XCmd),
        "xuninpro" => Some(CliBinaryName::XUninPro),
        "xunpro" => Some(CliBinaryName::XUnPro),
        _ => None,
    }
}

fn split_semicolon_list(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

pub fn parse_cli_line(raw_line: &str) -> Result<ParsedCliCommand, CliParseError> {
    let tokens = tokenize_cli_line(raw_line.trim());
    parse_cli_tokens(&tokens)
}

pub fn parse_cli_tokens(tokens: &[String]) -> Result<ParsedCliCommand, CliParseError> {
    if tokens.is_empty() {
        return Err(CliParseError::new(
            87,
            r#"Empty command. Use "XCmd /?" or "XUninPro /?" for usage."#,
        ));
    }

    let Some(binary) = normalize_binary(&tokens[0]) else {
        return Err(CliParseError::new(
            9009,
            format!(
                r#"Unknown CLI command "{}". Supported binaries: XCmd, XUninPro, XUnPro (Portable)."#,
                tokens[0]
            ),
        ));
    };

    let args = &tokens[1..];
    let has_help = args.iter().any(|a| {
        matches!(
            a.to_lowercase().as_str(),
            "/?" | "/help" | "-h" | "--help"
        )
    });

    if binary == CliBinaryName::XCmd {
        if has_help {
            return Ok(ParsedCliCommand::XCmdHelp);
        }

        let mut match_pattern = "*".to_string();
        let mut show_install_path = false;
        let mut show_uninstall_command = false;
        let mut page_pause = false;
        let mut i = 0usize;

        while i < args.len() {
            match args[i].to_lowercase().as_str() {
                "/m" => {
                    let Some(val) = args.get(i + 1).filter(|v| !v.starts_with('/')) else {
                        return Err(CliParseError::new(
                            87,
                            r#"Missing pattern value after /m. Example: XCmd /m "*Adobe*""#,
                        ));
                    };
                    match_pattern = val.clone();
                    i += 2;
                }
                "/i" => {
                    show_install_path = true;
                    i += 1;
                }
                "/u" => {
                    show_uninstall_command = true;
                    i += 1;
                }
                "/p" => {
                    page_pause = true;
                    i += 1;
                }
                _ => {
                    return Err(CliParseError::new(
                        87,
                        format!(
                            r#"Unrecognized XCmd parameter: "{}". Valid flags: /m "pattern", /i, /u, /p, /?"#,
                            args[i]
                        ),
                    ));
                }
            }
        }

        return Ok(ParsedCliCommand::XCmdList {
            match_pattern,
            show_install_path,
            show_uninstall_command,
            page_pause,
        });
    }

    if args.is_empty() || has_help {
        return Ok(ParsedCliCommand::XUninProHelp { binary });
    }

    let lower_args: Vec<String> = args.iter().map(|a| a.to_lowercase()).collect();

    if lower_args.iter().any(|a| a == "/hunter") {
        let mut seen_hunter = false;
        for (i, arg) in args.iter().enumerate() {
            match lower_args[i].as_str() {
                "/hunter" if !seen_hunter => seen_hunter = true,
                _ => {
                    return Err(CliParseError::new(
                        87,
                        format!(
                            r#"Unrecognized /hunter parameter: "{arg}". Usage: XUninPro /hunter"#
                        ),
                    ));
                }
            }
        }
        return Ok(ParsedCliCommand::HunterMode { binary });
    }

    if lower_args.iter().any(|a| a == "/update") {
        let mut seen_update = false;
        let mut silent = false;
        for (i, arg) in args.iter().enumerate() {
            match lower_args[i].as_str() {
                "/update" if !seen_update => seen_update = true,
                "/silent" => silent = true,
                _ => {
                    return Err(CliParseError::new(
                        87,
                        format!(
                            r#"Unrecognized /update parameter: "{arg}". Valid flags: /update, /silent"#
                        ),
                    ));
                }
            }
        }
        return Ok(ParsedCliCommand::SilentUpdate { binary, silent });
    }

    if let Some(mu_idx) = lower_args.iter().position(|a| a == "/mu") {
        let Some(program_name) = args.get(mu_idx + 1).filter(|v| !v.starts_with('/')) else {
            return Err(CliParseError::new(
                87,
                r#"Missing exact program name after /mu. Example: XUninPro /mu "7-Zip 24.08" /mode Moderate /64"#,
            ));
        };

        let mut install_path = None;
        let mut mode = ScanLevel::Moderate;
        let mut architecture = None;
        let mut i = 0usize;

        while i < args.len() {
            if i == mu_idx || i == mu_idx + 1 {
                i += 1;
                continue;
            }
            match lower_args[i].as_str() {
                "/path" => {
                    let Some(raw_path) = args.get(i + 1).filter(|v| !v.starts_with('/')) else {
                        return Err(CliParseError::new(
                            87,
                            "Missing directory path after /path.",
                        ));
                    };
                    if raw_path.ends_with('\\') {
                        let suggested = raw_path.trim_end_matches('\\');
                        return Err(CliParseError::with_hint(
                            87,
                            format!(
                                r#"Invalid /path value "{raw_path}": trailing backslash "\" is strictly forbidden by XUninPro CLI syntax."#
                            ),
                            format!(r#"Remove the trailing backslash and retry with: /path "{suggested}""#),
                        ));
                    }
                    install_path = Some(raw_path.clone());
                    i += 2;
                }
                "/mode" => {
                    let raw_mode = args.get(i + 1).map(|s| s.to_lowercase());
                    mode = match raw_mode.as_deref() {
                        Some("safe") => ScanLevel::Safe,
                        Some("moderate") => ScanLevel::Moderate,
                        Some("advanced") => ScanLevel::Advanced,
                        _ => {
                            return Err(CliParseError::new(
                                87,
                                format!(
                                    r#"Invalid /mode value "{}". Allowed values: Safe, Moderate, Advanced."#,
                                    args.get(i + 1).map(String::as_str).unwrap_or("")
                                ),
                            ));
                        }
                    };
                    i += 2;
                }
                "/32" => {
                    architecture = Some("x86");
                    i += 1;
                }
                "/64" => {
                    architecture = Some("x64");
                    i += 1;
                }
                _ => {
                    return Err(CliParseError::new(
                        87,
                        format!(
                            r#"Unrecognized /mu option: "{}". Supported: /path, /mode Safe|Moderate|Advanced, /32, /64."#,
                            args[i]
                        ),
                    ));
                }
            }
        }

        return Ok(ParsedCliCommand::StandardUninstall {
            binary,
            program_name: program_name.clone(),
            install_path,
            mode,
            architecture,
        });
    }

    if let Some(tu_idx) = lower_args.iter().position(|a| a == "/tu") {
        let Some(log_name) = args.get(tu_idx + 1).filter(|v| !v.starts_with('/')) else {
            return Err(CliParseError::new(
                87,
                r#"Missing traced program log name after /tu. Example: XUninPro /tu "OBS Studio 30.2""#,
            ));
        };
        for (i, arg) in args.iter().enumerate() {
            if i == tu_idx || i == tu_idx + 1 {
                continue;
            }
            return Err(CliParseError::new(
                87,
                format!(
                    r#"Unrecognized /tu parameter: "{arg}". Usage: XUninPro /tu "Program Name""#
                ),
            ));
        }
        return Ok(ParsedCliCommand::TracedUninstall {
            binary,
            log_name: log_name.clone(),
        });
    }

    if let Some(export_idx) = lower_args.iter().position(|a| a == "/export") {
        let Some(file_path) = args.get(export_idx + 1).filter(|v| !v.starts_with('/')) else {
            return Err(CliParseError::new(
                87,
                r#"Missing output file path after /export. Example: XUninPro /export "C:\Exports\apps.html" /all /html"#,
            ));
        };
        let mut include_all = false;
        let mut include_traced = false;
        let mut explicit_format: Option<ExportFormat> = None;

        for (i, arg) in args.iter().enumerate() {
            if i == export_idx || i == export_idx + 1 {
                continue;
            }
            match lower_args[i].as_str() {
                "/all" => include_all = true,
                "/traced" => include_traced = true,
                "/txt" => {
                    if explicit_format.is_some_and(|f| f != ExportFormat::Txt) {
                        return Err(CliParseError::new(
                            87,
                            "Conflicting export format flags specified. Use only one of /txt, /html, /xls.",
                        ));
                    }
                    explicit_format = Some(ExportFormat::Txt);
                }
                "/html" => {
                    if explicit_format.is_some_and(|f| f != ExportFormat::Html) {
                        return Err(CliParseError::new(
                            87,
                            "Conflicting export format flags specified. Use only one of /txt, /html, /xls.",
                        ));
                    }
                    explicit_format = Some(ExportFormat::Html);
                }
                "/xls" => {
                    if explicit_format.is_some_and(|f| f != ExportFormat::Xls) {
                        return Err(CliParseError::new(
                            87,
                            "Conflicting export format flags specified. Use only one of /txt, /html, /xls.",
                        ));
                    }
                    explicit_format = Some(ExportFormat::Xls);
                }
                _ => {
                    return Err(CliParseError::new(
                        87,
                        format!(
                            r#"Unrecognized /export parameter: "{arg}". Valid flags: /all, /traced, /txt, /html, /xls."#
                        ),
                    ));
                }
            }
        }

        if !include_all && !include_traced {
            include_all = true;
        }
        let lower_path = file_path.to_lowercase();
        let format = explicit_format.unwrap_or_else(|| {
            if lower_path.ends_with(".html") || lower_path.ends_with(".htm") {
                ExportFormat::Html
            } else if lower_path.ends_with(".xls") {
                ExportFormat::Xls
            } else {
                ExportFormat::Txt
            }
        });

        return Ok(ParsedCliCommand::ExportList {
            binary,
            file_path: file_path.clone(),
            include_all,
            include_traced,
            format,
        });
    }

    if let Some(wa_idx) = lower_args.iter().position(|a| a == "/wa") {
        let Some(raw_list) = args.get(wa_idx + 1).filter(|v| !v.starts_with('/')) else {
            return Err(CliParseError::new(
                87,
                r#"Missing semicolon-separated Windows App names after /wa. Example: XUninPro /wa "Xbox;Clipchamp""#,
            ));
        };
        for (i, arg) in args.iter().enumerate() {
            if i == wa_idx || i == wa_idx + 1 {
                continue;
            }
            return Err(CliParseError::new(
                87,
                format!(
                    r#"Unrecognized /wa parameter: "{arg}". Usage: XUninPro /wa "App1;App2""#
                ),
            ));
        }
        let app_names = split_semicolon_list(raw_list);
        if app_names.is_empty() {
            return Err(CliParseError::new(
                87,
                "Provide at least one Windows App name after /wa.",
            ));
        }
        return Ok(ParsedCliCommand::WindowsApps { binary, app_names });
    }

    if let Some(be_idx) = lower_args.iter().position(|a| a == "/be") {
        let Some(raw_list) = args.get(be_idx + 1).filter(|v| !v.starts_with('/')) else {
            return Err(CliParseError::new(
                87,
                r#"Missing semicolon-separated extension names after /be. Example: XUninPro /be "uBlock Origin;Dark Reader" /chrome "Default""#,
            ));
        };
        let extension_names = split_semicolon_list(raw_list);
        if extension_names.is_empty() {
            return Err(CliParseError::new(
                87,
                "Provide at least one extension name after /be.",
            ));
        }
        let mut browsers = Vec::new();
        let mut profile_name = None;

        for (i, arg) in args.iter().enumerate() {
            if i == be_idx || i == be_idx + 1 {
                continue;
            }
            match lower_args[i].as_str() {
                "/ie" => browsers.push(BrowserId::Ie),
                "/edge" => browsers.push(BrowserId::Edge),
                "/chrome" => browsers.push(BrowserId::Chrome),
                "/firefox" => browsers.push(BrowserId::Firefox),
                "/opera" => browsers.push(BrowserId::Opera),
                other if !other.starts_with('/') => profile_name = Some(arg.clone()),
                _ => {
                    return Err(CliParseError::new(
                        87,
                        format!(
                            r#"Unknown /be flag "{arg}". Valid browser flags: /ie, /edge, /chrome, /firefox, /opera."#
                        ),
                    ));
                }
            }
        }

        return Ok(ParsedCliCommand::BrowserExtensions {
            binary,
            extension_names,
            browsers,
            profile_name,
        });
    }

    let binary_name = match binary {
        CliBinaryName::XCmd => "XCmd",
        CliBinaryName::XUninPro => "XUninPro",
        CliBinaryName::XUnPro => "XUnPro",
    };
    Err(CliParseError::new(
        87,
        format!(
            r#"Unrecognized {binary_name} command arguments: "{}". Run "{binary_name} /?" for syntax."#,
            args.join(" ")
        ),
    ))
}
