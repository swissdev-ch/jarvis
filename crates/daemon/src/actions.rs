//! Natural-language intent extraction, `<think>` stripping, and structured LLM action tag parsing.

use jarvis_core::{DynamicVisualScene, VisualBarItem, VisualOrbitNode};
use jarvis_tools_pc::DesktopAction;

/// Streaming filter that removes `<think>...</think>` reasoning blocks and `[[DIRECTIVE:...]]`
/// action tags in real time BEFORE tokens reach the HUD transcript or TTS synthesizer.
#[derive(Debug, Default)]
pub struct StreamDisplayFilter {
    pending: String,
    in_think: bool,
    in_directive: bool,
}

impl StreamDisplayFilter {
    /// Consumes a raw streaming chunk and returns only clean user-visible text.
    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let mut out = String::new();

        loop {
            if self.in_think {
                if let Some(end) = self.pending.find("</think>") {
                    self.pending.drain(..end + "</think>".len());
                    self.in_think = false;
                } else {
                    keep_tail(&mut self.pending, 8);
                    break;
                }
            } else if self.in_directive {
                if let Some(end) = self.pending.find("]]") {
                    self.pending.drain(..end + 2);
                    self.in_directive = false;
                } else {
                    keep_tail(&mut self.pending, 2);
                    break;
                }
            } else {
                let think_pos = self.pending.find("<think>");
                let dir_pos = self.pending.find("[[");
                match (think_pos, dir_pos) {
                    (Some(t), Some(d)) if t <= d => {
                        out.push_str(&self.pending[..t]);
                        self.pending.drain(..t + "<think>".len());
                        self.in_think = true;
                    }
                    (Some(_), Some(d)) | (None, Some(d)) => {
                        out.push_str(&self.pending[..d]);
                        self.pending.drain(..d + 2);
                        self.in_directive = true;
                    }
                    (Some(t), None) => {
                        out.push_str(&self.pending[..t]);
                        self.pending.drain(..t + "<think>".len());
                        self.in_think = true;
                    }
                    (None, None) => {
                        // Hold back up to 7 trailing bytes in case `<think>` or `[[` is split across chunks.
                        let safe = safe_prefix_len(&self.pending, 7);
                        if safe > 0 {
                            out.push_str(&self.pending[..safe]);
                            self.pending.drain(..safe);
                        }
                        break;
                    }
                }
            }
        }
        out
    }

    /// Flushes any trailing clean text when the stream completes.
    pub fn finish(&mut self) -> String {
        if self.in_think || self.in_directive {
            self.pending.clear();
            return String::new();
        }
        std::mem::take(&mut self.pending)
    }
}

fn safe_prefix_len(s: &str, hold_back: usize) -> usize {
    if s.len() <= hold_back {
        return 0;
    }
    let mut idx = s.len() - hold_back;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn keep_tail(s: &mut String, tail_bytes: usize) {
    if s.len() <= tail_bytes {
        return;
    }
    let mut cut = s.len() - tail_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    if cut > 0 {
        s.drain(..cut);
    }
}

/// Strips `<think>...</think>` internal reasoning tags so history and HUD stay clean & compact.
#[must_use]
pub fn strip_think_tags(raw: &str) -> String {
    let mut out = raw.to_owned();
    while let Some(start) = out.find("<think>") {
        if let Some(end_rel) = out[start..].find("</think>") {
            let end = start + end_rel + "</think>".len();
            out.drain(start..end);
        } else {
            out.truncate(start);
            break;
        }
    }
    out.trim().to_owned()
}

/// Structured directives that the LLM (local or cloud) can emit at the end of a response.
#[derive(Debug, Clone)]
pub enum LlmDirective {
    OpenMap(String),
    OpenBrowser(String),
    ShowVisual(DynamicVisualScene),
    LiveCanvas(String),
    DesktopAction(DesktopAction),
    AgentDone(String),
}

/// How an operator prompt should enter the supervised Laptop-Control Agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentEntryMode {
    /// Direct explicit `/ps <cmd>` PowerShell command (still requires HUD Approval!).
    DirectPowerShell(String),
    /// Multi-step autonomous supervised goal (PowerShell + Screen Vision + Mouse/Keyboard).
    MultiStepGoal(String),
}

fn parse_xy_pair(raw: &str) -> Option<(i32, i32)> {
    let nums: Vec<i32> = raw
        .split(|c: char| !c.is_ascii_digit() && c != '-')
        .filter(|s| !s.is_empty() && *s != "-")
        .filter_map(|s| s.parse::<i32>().ok())
        .collect();
    if nums.len() >= 2 {
        Some((nums[0], nums[1]))
    } else {
        None
    }
}

/// Extracts `[[TAG:...]]` directives from an LLM reply and returns `(clean_text, directives)`.
#[must_use]
pub fn extract_llm_directives(reply: &str) -> (String, Vec<LlmDirective>) {
    let mut directives = Vec::new();
    let mut cleaned = String::with_capacity(reply.len());
    let mut rest = reply;

    while let Some(start) = rest.find("[[") {
        cleaned.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("]]") else {
            cleaned.push_str(&rest[start..]);
            return (cleaned.trim().to_owned(), directives);
        };
        let inner = &after_open[..end];
        rest = &after_open[end + 2..];

        if let Some(city) = inner.strip_prefix("OPEN_MAP:") {
            let c = city.trim();
            if !c.is_empty() {
                directives.push(LlmDirective::OpenMap(c.to_owned()));
            }
        } else if let Some(url) = inner.strip_prefix("OPEN_BROWSER:") {
            let u = url.trim();
            if !u.is_empty() {
                directives.push(LlmDirective::OpenBrowser(u.to_owned()));
            }
        } else if let Some(spec) = inner.strip_prefix("LIVE_CANVAS:") {
            let s = spec.trim();
            if !s.is_empty() {
                directives.push(LlmDirective::LiveCanvas(s.to_owned()));
            }
        } else if let Some(json) = inner.strip_prefix("VISUAL:") {
            if let Ok(scene) = serde_json::from_str::<DynamicVisualScene>(json.trim()) {
                directives.push(LlmDirective::ShowVisual(scene));
            }
        } else if let Some(ps_cmd) = inner.strip_prefix("AGENT_PS:") {
            let cmd = ps_cmd.trim();
            if !cmd.is_empty() {
                directives.push(LlmDirective::DesktopAction(DesktopAction::RunPowerShell {
                    command: cmd.to_owned(),
                }));
            }
        } else if inner.trim() == "AGENT_SCREEN" || inner.starts_with("AGENT_SCREEN:") {
            directives.push(LlmDirective::DesktopAction(DesktopAction::CaptureScreen));
        } else if let Some(click_arg) = inner.strip_prefix("AGENT_CLICK:") {
            let trimmed = click_arg.trim();
            if let Ok(act) = serde_json::from_str::<DesktopAction>(trimmed) {
                directives.push(LlmDirective::DesktopAction(act));
            } else if let Some((x, y)) = parse_xy_pair(trimmed) {
                let lower = trimmed.to_ascii_lowercase();
                directives.push(LlmDirective::DesktopAction(DesktopAction::MouseClick {
                    x: Some(x),
                    y: Some(y),
                    right_button: lower.contains("right"),
                    double_click: lower.contains("double"),
                }));
            }
        } else if let Some(move_arg) = inner.strip_prefix("AGENT_MOVE:") {
            if let Some((x, y)) = parse_xy_pair(move_arg) {
                directives.push(LlmDirective::DesktopAction(DesktopAction::MouseMove { x, y }));
            }
        } else if let Some(scroll_arg) = inner.strip_prefix("AGENT_SCROLL:") {
            let num: Option<i32> = scroll_arg
                .split(|c: char| !c.is_ascii_digit() && c != '-')
                .find_map(|s| s.parse::<i32>().ok());
            if let Some(delta) = num {
                directives.push(LlmDirective::DesktopAction(DesktopAction::MouseScroll {
                    delta: delta.clamp(-30, 30),
                }));
            }
        } else if let Some(type_arg) = inner.strip_prefix("AGENT_TYPE:") {
            let t = type_arg.trim();
            if !t.is_empty() {
                directives.push(LlmDirective::DesktopAction(DesktopAction::TypeText {
                    text: t.to_owned(),
                }));
            }
        } else if let Some(key_arg) = inner.strip_prefix("AGENT_KEY:") {
            let k = key_arg.trim();
            if !k.is_empty() {
                directives.push(LlmDirective::DesktopAction(DesktopAction::KeyCombo {
                    combo: k.to_owned(),
                }));
            }
        } else if let Some(done_msg) = inner.strip_prefix("AGENT_DONE:") {
            directives.push(LlmDirective::AgentDone(done_msg.trim().to_owned()));
        } else if let Some(json) = inner.strip_prefix("PC_ACTION:")
            && let Ok(act) = serde_json::from_str::<DesktopAction>(json.trim())
        {
            directives.push(LlmDirective::DesktopAction(act));
        }
    }
    cleaned.push_str(rest);
    (cleaned.trim().to_owned(), directives)
}

/// Detects prompts that should enter the supervised multi-step Laptop Control Agent
/// (PowerShell + Screen Vision + Mouse/Keyboard loop with per-step HUD Authorization).
#[must_use]
pub fn detect_agent_task_intent(prompt: &str) -> Option<AgentEntryMode> {
    let trimmed = prompt.trim();
    if let Some(rest) = trimmed.strip_prefix("/ps ") {
        let cmd = rest.trim();
        if !cmd.is_empty() {
            return Some(AgentEntryMode::DirectPowerShell(cmd.to_owned()));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("/agent ") {
        let goal = rest.trim();
        if !goal.is_empty() {
            return Some(AgentEntryMode::MultiStepGoal(goal.to_owned()));
        }
    }

    let lower = trimmed.to_lowercase();
    let triggers = [
        "per powershell",
        "mit powershell",
        "in powershell",
        "powershell",
        "übernimm die kontrolle",
        "uebernimm die kontrolle",
        "kontrolle über meinen laptop",
        "kontrolle über den laptop",
        "steuere meinen laptop",
        "steuere den laptop",
        "steuere meinen pc",
        "steuere den pc",
        "ob ein neues windows update",
        "ob windows updates verfügbar",
        "prüfe auf windows updates",
        "pruefe auf windows updates",
        "schau ob ein update",
        "welche programme laufen",
        "welche prozesse laufen",
        "fressen am meisten ram",
        "wie viel speicherplatz",
        "wieviel speicherplatz",
        "dateien in meinem",
        "dateien im ordner",
        "ordner aufräumen",
        "klicke auf dem bildschirm",
        "take control of my laptop",
        "run powershell",
    ];
    if triggers.iter().any(|t| lower.contains(t)) {
        return Some(AgentEntryMode::MultiStepGoal(trimmed.to_owned()));
    }
    None
}

/// Detects whether a user prompt is asking for live internet news or current events.
#[must_use]
pub fn detect_live_news_query(prompt: &str) -> Option<String> {
    let lower = prompt.to_lowercase();
    if let Some(rest) = lower.strip_prefix("/news") {
        return Some(rest.trim().to_owned());
    }
    let news_keywords = [
        "aktuelle news",
        "aktuellen news",
        "neueste news",
        "nachrichten",
        "schlagzeilen",
        "was ist heute passiert",
        "latest news",
        "current news",
        "suche im internet",
        "such im internet",
        "google nach",
        "im internet nach",
    ];
    if news_keywords.iter().any(|kw| lower.contains(kw)) {
        // Strip boilerplate words to form a crisp search topic
        let cleaned = lower
            .replace("was sind die", "")
            .replace("aktuelle news", "")
            .replace("aktuellen news", "")
            .replace("nachrichten", "")
            .replace("suche im internet nach", "")
            .replace("such im internet nach", "")
            .replace("über", "")
            .replace("aus der", "")
            .trim_matches([' ', '?', '!', '.', ','])
            .to_owned();
        return Some(cleaned);
    }
    None
}

/// Detects natural-language requests to open a website, map, or search in the default browser.
#[must_use]
pub fn detect_browser_intent(
    prompt: &str,
    last_map_url: Option<&str>,
    last_map_city: Option<&str>,
) -> Option<String> {
    let trimmed = prompt.trim();
    if let Some(rest) = trimmed.strip_prefix("/browse ") {
        let u = rest.trim();
        if !u.is_empty() {
            return Some(u.to_owned());
        }
    }
    let lower = trimmed.to_lowercase();

    // Explicit negation guard: "nichts im Browser", "nicht im Browser", "kein Browser"
    if lower.contains("nicht im browser")
        || lower.contains("nichts im browser")
        || lower.contains("kein browser")
        || lower.contains("keinen browser")
        || lower.contains("not in browser")
        || lower.contains("not in the browser")
    {
        return None;
    }

    let explicit_in_browser = lower.contains("im browser")
        || lower.contains("browser öffnen")
        || lower.contains("in meinem browser")
        || lower.contains("open in browser")
        || lower.contains("in the browser");

    let mentions_browser = explicit_in_browser
        || lower.contains("website öffnen")
        || lower.contains("webseite öffnen")
        || lower.contains("öffne http")
        || lower.contains("oeffne http")
        || lower.contains("öffne www.")
        || lower.contains("youtube")
        || lower.contains("google maps")
        || lower.contains("google.com")
        || lower.contains("github.com")
        || lower.contains("wikipedia");

    let wants_open = explicit_in_browser
        || lower.contains("öffne")
        || lower.contains("oeffne")
        || lower.contains("fne ")
        || lower.contains("open")
        || lower.contains("starte")
        || lower.contains("zeig")
        || lower.contains("mach")
        || lower.contains("aufmachen");

    if !(mentions_browser && wants_open) {
        return None;
    }

    // 1. Explicit URL or domain token in prompt
    for token in trimmed.split_whitespace() {
        let clean = token.trim_matches(['"', '\'', '(', ')', ',', '.', '!', '?']);
        let tl = clean.to_ascii_lowercase();
        if tl.starts_with("http://")
            || tl.starts_with("https://")
            || tl.starts_with("www.")
            || (clean.contains('.')
                && (tl.ends_with(".com")
                    || tl.ends_with(".ch")
                    || tl.ends_with(".de")
                    || tl.ends_with(".org")
                    || tl.ends_with(".net")
                    || tl.ends_with(".io")))
        {
            return Some(clean.to_owned());
        }
    }

    // 2. Map-in-browser request (prioritize Google Maps when explicitly requested!)
    let wants_google_maps = lower.contains("google maps")
        || (lower.contains("google")
            && (lower.contains("karte") || lower.contains("map") || last_map_city.is_some()));
    if wants_google_maps {
        if let Some(city) = crate::map_atlas::extract_map_city_intent(trimmed)
            .or_else(|| last_map_city.map(str::to_owned))
        {
            let encoded: String = url::form_urlencoded::byte_serialize(city.as_bytes()).collect();
            return Some(format!("https://www.google.com/maps/search/{encoded}"));
        }
        return Some("https://maps.google.com".to_owned());
    }

    if lower.contains("karte") || lower.contains("map") || lower.contains("maps") {
        if let Some(city) = crate::map_atlas::extract_map_city_intent(trimmed) {
            let encoded: String = url::form_urlencoded::byte_serialize(city.as_bytes()).collect();
            return Some(format!(
                "https://www.openstreetmap.org/search?query={encoded}"
            ));
        }
        if let Some(prev_url) = last_map_url {
            return Some(prev_url.to_owned());
        }
        return Some("https://www.openstreetmap.org".to_owned());
    }

    // 3. Common shortcut websites
    for (kw, url) in [
        ("youtube", "https://www.youtube.com"),
        ("wikipedia", "https://de.wikipedia.org"),
        ("github", "https://github.com/swissdev-ch/jarvis"),
        ("google", "https://www.google.com"),
        ("srf", "https://www.srf.ch"),
        ("tagesschau", "https://www.tagesschau.de"),
        ("wetter", "https://www.meteoschweiz.admin.ch"),
        ("reddit", "https://www.reddit.com"),
        ("amazon", "https://www.amazon.de"),
        ("spotify", "https://open.spotify.com"),
        ("twitch", "https://www.twitch.tv"),
        ("news", "https://news.google.com/?hl=de&gl=CH"),
    ] {
        if lower.contains(kw) {
            return Some(url.to_owned());
        }
    }

    // 4. Generic "Öffne <X> im Browser" -> open clean search query in default browser
    let query = lower
        .replace("öffne", "")
        .replace("oeffne", "")
        .replace("nun", "")
        .replace("bitte", "")
        .replace("im browser", "")
        .replace("in meinem browser", "")
        .replace("open in browser", "")
        .replace("in the browser", "")
        .trim_matches([' ', '.', '!', '?', ',', '"'])
        .to_owned();
    if !query.is_empty() {
        let encoded: String = url::form_urlencoded::byte_serialize(query.as_bytes()).collect();
        return Some(format!("https://duckduckgo.com/?q={encoded}"));
    }
    None
}

/// Detects natural-language requests for Screen Vision ("Was siehst du auf meinem Bildschirm?").
#[must_use]
pub fn detect_screen_vision_intent(prompt: &str) -> Option<String> {
    let trimmed = prompt.trim();
    if let Some(rest) = trimmed.strip_prefix("/screen") {
        let q = rest.trim();
        return Some(if q.is_empty() {
            "Beschreibe kurz, was auf meinem Bildschirm zu sehen ist.".to_owned()
        } else {
            q.to_owned()
        });
    }
    let lower = trimmed.to_lowercase();
    if lower.contains("auf meinem bildschirm")
        || lower.contains("meinen bildschirm")
        || lower.contains("mein screen")
        || lower.contains("my screen")
        || lower.contains("screenshot")
        || lower.contains("was siehst du")
    {
        return Some(trimmed.to_owned());
    }
    None
}

/// Detects natural-language laptop control commands (always routed through HUD Approval!).
#[must_use]
pub fn detect_desktop_control_intent(prompt: &str) -> Option<DesktopAction> {
    let trimmed = prompt.trim();
    let lower = trimmed.to_lowercase();

    if let Some(rest) = trimmed.strip_prefix("/app ") {
        return Some(DesktopAction::LaunchApp {
            app_id: rest.trim().to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("/type ") {
        return Some(DesktopAction::TypeText {
            text: rest.to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("/key ") {
        return Some(DesktopAction::KeyCombo {
            combo: rest.trim().to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("/click") {
        let coords: Vec<i32> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<i32>().ok())
            .collect();
        let (x, y) = if coords.len() >= 2 {
            (Some(coords[0]), Some(coords[1]))
        } else {
            (None, None)
        };
        return Some(DesktopAction::MouseClick {
            x,
            y,
            right_button: false,
            double_click: false,
        });
    }

    // Windows Settings & Windows Update direct system control (always HUD-approved!)
    if lower.contains("windows update")
        || lower.contains("windows-update")
        || (lower.contains("einstellungen") && lower.contains("update"))
    {
        return Some(DesktopAction::OpenWindowsSettings {
            uri: "ms-settings:windowsupdate".to_owned(),
        });
    }
    if lower.contains("einstellungen") || lower.contains("windows settings") || lower.contains("systemeinstellungen") {
        let uri = if lower.contains("wlan") || lower.contains("wifi") || lower.contains("netzwerk") {
            "ms-settings:network-wifi"
        } else if lower.contains("bluetooth") {
            "ms-settings:bluetooth"
        } else if lower.contains("bildschirm") || lower.contains("anzeige") || lower.contains("display") {
            "ms-settings:display"
        } else if lower.contains("sound") || lower.contains("ton") || lower.contains("audio") {
            "ms-settings:sound"
        } else if lower.contains("akku") || lower.contains("energie") || lower.contains("power") {
            "ms-settings:powersleep"
        } else if lower.contains("apps") {
            "ms-settings:appsfeatures"
        } else {
            "ms-settings:"
        };
        return Some(DesktopAction::OpenWindowsSettings {
            uri: uri.to_owned(),
        });
    }

    // Natural mouse movement & clicking (always HUD-approved!)
    if lower.contains("maus") || lower.contains("cursor") || lower.contains("mouse") {
        let nums: Vec<i32> = trimmed
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|s| s.parse::<i32>().ok())
            .collect();
        if nums.len() >= 2 && (lower.contains("bewege") || lower.contains("move") || lower.contains("nach")) {
            return Some(DesktopAction::MouseMove {
                x: nums[0],
                y: nums[1],
            });
        }
        if lower.contains("mitte") || lower.contains("center") {
            let (w, h) = jarvis_tools_pc::primary_screen_size();
            return Some(DesktopAction::MouseMove { x: w / 2, y: h / 2 });
        }
        if lower.contains("nach links") || lower.contains("move left") {
            return Some(DesktopAction::MouseMoveRelative { dx: -220, dy: 0 });
        }
        if lower.contains("nach rechts") || lower.contains("move right") {
            return Some(DesktopAction::MouseMoveRelative { dx: 220, dy: 0 });
        }
        if lower.contains("nach oben") || lower.contains("move up") {
            return Some(DesktopAction::MouseMoveRelative { dx: 0, dy: -180 });
        }
        if lower.contains("nach unten") || lower.contains("move down") {
            return Some(DesktopAction::MouseMoveRelative { dx: 0, dy: 180 });
        }
    }
    if lower.contains("doppelklick") || lower.contains("double click") {
        return Some(DesktopAction::MouseClick {
            x: None,
            y: None,
            right_button: false,
            double_click: true,
        });
    }
    if lower.contains("rechtsklick") || lower.contains("right click") {
        return Some(DesktopAction::MouseClick {
            x: None,
            y: None,
            right_button: true,
            double_click: false,
        });
    }
    if lower.contains("klicke hier") || lower.contains("linksklick") || lower.contains("left click") {
        return Some(DesktopAction::MouseClick {
            x: None,
            y: None,
            right_button: false,
            double_click: false,
        });
    }

    // Natural German/English media & allowlisted app triggers
    if lower.contains("lautstärke lauter") || lower.contains("lauter machen") || lower.contains("volume up") {
        return Some(DesktopAction::KeyCombo {
            combo: "vol_up".to_owned(),
        });
    }
    if lower.contains("lautstärke leiser") || lower.contains("leiser machen") || lower.contains("volume down") {
        return Some(DesktopAction::KeyCombo {
            combo: "vol_down".to_owned(),
        });
    }
    if lower.contains("ton aus") || lower.contains("stumm schalten") || lower.contains("mute") {
        return Some(DesktopAction::KeyCombo {
            combo: "vol_mute".to_owned(),
        });
    }
    if lower.contains("musik pause") || lower.contains("play pause") || lower.contains("wiedergabe pausieren") {
        return Some(DesktopAction::KeyCombo {
            combo: "media_play".to_owned(),
        });
    }
    let wants_open = lower.contains("öffne") || lower.contains("oeffne") || lower.contains("starte") || lower.contains("open ");
    if wants_open {
        for (kw, id) in [
            ("rechner", "calc"),
            ("calculator", "calc"),
            ("taschenrechner", "calc"),
            ("notepad", "notepad"),
            ("editor", "notepad"),
            ("explorer", "explorer"),
            ("taskmanager", "taskmgr"),
            ("task manager", "taskmgr"),
            ("vs code", "code"),
            ("vscode", "code"),
            ("terminal", "wt"),
        ] {
            if lower.contains(kw) {
                return Some(DesktopAction::LaunchApp {
                    app_id: id.to_owned(),
                });
            }
        }
    }
    None
}

/// Builds a quick animated visual briefing from live news headlines.
#[must_use]
pub fn build_news_visual(topic: &str, headlines: &[(String, String)]) -> DynamicVisualScene {
    let title = if topic.is_empty() {
        "LIVE NEWS BRIEFING // CH & WORLD".to_owned()
    } else {
        format!("LIVE NEWS // {}", topic.to_ascii_uppercase())
    };
    DynamicVisualScene {
        title,
        subtitle: format!("{} LIVE SOURCES (TAINTED WEB DATA)", headlines.len()),
        summary: "Aktuelle Schlagzeilen live abgerufen (Google News RSS) und an lokales KI-Modell übergeben.".to_owned(),
        bars: vec![
            VisualBarItem {
                label: "SOURCES FETCHED".to_owned(),
                value: headlines.len() as f32,
                max_value: 8.0_f32,
                unit: "feeds".to_owned(),
            },
            VisualBarItem {
                label: "TAINT ISOLATION".to_owned(),
                value: 100.0_f32,
                max_value: 100.0_f32,
                unit: "%".to_owned(),
            },
        ],
        orbits: vec![
            VisualOrbitNode {
                label: "RSS FEED".to_owned(),
                radius_norm: 0.45,
                speed: 0.9,
                amber: true,
            },
            VisualOrbitNode {
                label: "LOCAL AI".to_owned(),
                radius_norm: 0.78,
                speed: -0.55,
                amber: false,
            },
        ],
        bullets: headlines
            .iter()
            .take(6)
            .map(|(src, t)| format!("[{src}] {t}"))
            .collect(),
        browser_url: Some("https://news.google.com/?hl=de&gl=CH".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_think_tags_removes_qwen3_reasoning() {
        let raw = "<think>Let me analyze this carefully...</think>\nGuten Abend, Sir.";
        assert_eq!(strip_think_tags(raw), "Guten Abend, Sir.");
    }

    #[test]
    fn extracts_llm_directives_cleanly() {
        let raw = "Ich öffne London.\n[[OPEN_MAP:London]]\n[[OPEN_BROWSER:https://example.com]]\n[[AGENT_PS:Get-Date]]\n[[AGENT_CLICK:640,480]]\n[[AGENT_SCREEN]]";
        let (clean, dirs) = extract_llm_directives(raw);
        assert_eq!(clean, "Ich öffne London.");
        assert_eq!(dirs.len(), 5);
        assert!(matches!(
            detect_agent_task_intent("Schau ob ein neues Windows Update verfügbar ist"),
            Some(AgentEntryMode::MultiStepGoal(_))
        ));
        assert!(matches!(
            detect_agent_task_intent("/ps Get-Process"),
            Some(AgentEntryMode::DirectPowerShell(_))
        ));
    }

    #[test]
    fn detects_browser_and_news_intents() {
        assert_eq!(
            detect_browser_intent("Öffne youtube im Browser", None, None).as_deref(),
            Some("https://www.youtube.com")
        );
        assert_eq!(
            detect_browser_intent(
                "Öffne nun die Karte im Browser.",
                Some("https://www.openstreetmap.org/#map=12/51.5074/-0.1278"),
                Some("London"),
            )
            .as_deref(),
            Some("https://www.openstreetmap.org/#map=12/51.5074/-0.1278")
        );
        assert_eq!(
            detect_browser_intent(
                "Ich habe gesagt, du sollst es im Browser öffnen auf Google Maps.",
                Some("https://www.openstreetmap.org/#map=12/51.5074/-0.1278"),
                Some("London"),
            )
            .as_deref(),
            Some("https://www.google.com/maps/search/London")
        );
        // Negation must NOT trigger browser open!
        assert!(
            detect_browser_intent(
                "Hauseigene Einstellungen von Windows öffnen, nichts im Browser.",
                None,
                None,
            )
            .is_none()
        );
        assert!(matches!(
            detect_desktop_control_intent("Einstellungen öffnen und unter Updates schauen, ob ein neues Windows Update verfügbar ist."),
            Some(DesktopAction::OpenWindowsSettings { ref uri }) if uri == "ms-settings:windowsupdate"
        ));
        assert!(detect_live_news_query("Was sind die aktuellen News aus der Schweiz?").is_some());
        assert!(detect_screen_vision_intent("Was siehst du auf meinem Bildschirm?").is_some());
    }

    #[test]
    fn stream_display_filter_suppresses_split_think_and_directive_tags() {
        let mut f = StreamDisplayFilter::default();
        let mut out = String::new();
        for chunk in [
            "<thi",
            "nk>internal english thought</th",
            "ink>Guten Abend, Sir. [[OPEN_",
            "MAP:London]]",
        ] {
            out.push_str(&f.push(chunk));
        }
        out.push_str(&f.finish());
        assert_eq!(out.trim(), "Guten Abend, Sir.");
    }
}
