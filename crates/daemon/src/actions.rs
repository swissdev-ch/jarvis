//! Natural-language intent extraction, `<think>` stripping, and structured LLM action tag parsing.

use jarvis_core::{DynamicVisualScene, VisualBarItem, VisualOrbitNode};
use jarvis_tools_pc::DesktopAction;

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
        } else if let Some(json) = inner.strip_prefix("PC_ACTION:")
            && let Ok(act) = serde_json::from_str::<DesktopAction>(json.trim())
        {
            directives.push(LlmDirective::DesktopAction(act));
        }
    }
    cleaned.push_str(rest);
    (cleaned.trim().to_owned(), directives)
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

/// Detects natural-language requests to open a website in the default browser.
#[must_use]
pub fn detect_browser_intent(prompt: &str) -> Option<String> {
    let trimmed = prompt.trim();
    if let Some(rest) = trimmed.strip_prefix("/browse ") {
        let u = rest.trim();
        if !u.is_empty() {
            return Some(u.to_owned());
        }
    }
    let lower = trimmed.to_lowercase();
    let mentions_browser = lower.contains("im browser")
        || lower.contains("browser öffnen")
        || lower.contains("website öffnen")
        || lower.contains("webseite öffnen")
        || lower.contains("open in browser")
        || lower.contains("öffne http")
        || lower.contains("oeffne http")
        || lower.contains("öffne www.")
        || lower.contains("youtube")
        || lower.contains("google.com")
        || lower.contains("github.com")
        || lower.contains("wikipedia");

    let wants_open = lower.contains("öffne")
        || lower.contains("oeffne")
        || lower.contains("open")
        || lower.contains("starte")
        || lower.contains("zeig");

    if !(mentions_browser && wants_open) {
        return None;
    }

    // Look for explicit URL or domain token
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

    // Common shortcut sites
    if lower.contains("youtube") {
        return Some("https://www.youtube.com".to_owned());
    }
    if lower.contains("wikipedia") {
        return Some("https://de.wikipedia.org".to_owned());
    }
    if lower.contains("github") {
        return Some("https://github.com/swissdev-ch/jarvis".to_owned());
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
        let raw = "Ich öffne London.\n[[OPEN_MAP:London]]\n[[OPEN_BROWSER:https://example.com]]";
        let (clean, dirs) = extract_llm_directives(raw);
        assert_eq!(clean, "Ich öffne London.");
        assert_eq!(dirs.len(), 2);
    }

    #[test]
    fn detects_browser_and_news_intents() {
        assert_eq!(
            detect_browser_intent("Öffne youtube im Browser").as_deref(),
            Some("https://www.youtube.com")
        );
        assert!(detect_live_news_query("Was sind die aktuellen News aus der Schweiz?").is_some());
        assert!(detect_screen_vision_intent("Was siehst du auf meinem Bildschirm?").is_some());
    }
}
