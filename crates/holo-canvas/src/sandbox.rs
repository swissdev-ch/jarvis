//! Zero-Trust HTML/JS Sandbox Wrapper for AI live-coded OLED Holo-Canvas windows.
//!
//! Enforces:
//! - Authoritative strict Content-Security-Policy (`connect-src 'none'`, `default-src 'none'`)
//! - Stripping of external `<script src>`, `<link href>`, `<iframe>`, `<object>`, `<embed>`, `<base>`
//! - Stripping of any AI-supplied CSP meta overrides
//! - Pure `#000000` OLED Stark HUD overlay bar with `[PIN]`, `[CODE]`, `[RELOAD]` and JS error catcher

use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxNetworkPolicy {
    /// Hard Air-Gap: literally zero external loads (`default-src 'none'; connect-src 'none'`).
    AirGapPixelOnly,
    /// Online Map Tiles ONLY: allows `img-src https://*.tile.openstreetmap.org data: blob:`,
    /// while STILL blocking `connect-src`, external scripts, iframes, and navigation!
    OsmTilesOnly,
}

impl SandboxNetworkPolicy {
    #[must_use]
    pub const fn csp_header(self) -> &'static str {
        match self {
            Self::AirGapPixelOnly => {
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';"
            }
            Self::OsmTilesOnly => {
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src http://jarvistile.localhost https://jarvistile.localhost jarvistile: data: blob:; font-src data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';"
            }
        }
    }

    #[must_use]
    pub const fn badge_label(self) -> &'static str {
        match self {
            Self::AirGapPixelOnly => "SANDBOX: AIR-GAP PIXEL-ONLY",
            Self::OsmTilesOnly => "SANDBOX: OSM TILES ONLY",
        }
    }
}

/// Strips dangerous external tags and AI-provided CSP tags from untrusted/AI-generated HTML.
#[must_use]
pub fn strip_forbidden_tags(raw_html: &str) -> String {
    let patterns = [
        // Strip any CSP meta tags so our authoritative host CSP always wins
        r"(?is)<meta[^>]*content-security-policy[^>]*>",
        // Strip external script includes (<script ... src=...>...</script>)
        r"(?is)<script\b[^>]*\bsrc\s*=[^>]*>.*?</script>",
        r"(?is)<script\b[^>]*\bsrc\s*=[^>]*/?>",
        // Strip external stylesheets / preloads
        r"(?is)<link\b[^>]*\bhref\s*=[^>]*>",
        // Strip frames, objects, embeds, and base URL hijacks
        r"(?is)<iframe\b[^>]*>.*?</iframe>",
        r"(?is)<iframe\b[^>]*>",
        r"(?is)<object\b[^>]*>.*?</object>",
        r"(?is)<embed\b[^>]*>",
        r"(?is)<base\b[^>]*>",
    ];

    let mut out = raw_html.to_owned();
    for pat in patterns {
        if let Ok(re) = Regex::new(pat) {
            out = re.replace_all(&out, "").into_owned();
        }
    }
    out
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Wraps raw AI-generated HTML/CSS/Canvas/SVG/JS in the authoritative pure-OLED Stark Sandbox Shell.
#[must_use]
pub fn wrap_in_stark_sandbox_shell(
    raw_html: &str,
    title: &str,
    policy: SandboxNetworkPolicy,
) -> String {
    let cleaned = strip_forbidden_tags(raw_html);
    let csp = policy.csp_header();
    let badge = policy.badge_label();
    let escaped_title = html_escape(title);
    let escaped_source = html_escape(&cleaned);

    let head_inject = format!(
        r#"<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<style id="__jarvis_stark_base">
  :root {{
    --jarvis-bg: #000000;
    --jarvis-cyan: #38D9FF;
    --jarvis-ice: #9CEBFF;
    --jarvis-amber: #FFB020;
    --jarvis-red: #FF4858;
    --jarvis-text: #D6F4FF;
    --jarvis-line: #0E4A66;
  }}
  html, body {{
    background-color: #000000 !important;
    color: #D6F4FF;
    margin: 0;
    padding: 0;
    width: 100%;
    height: 100%;
    overflow: hidden;
    font-family: 'Cascadia Mono', Consolas, 'Segoe UI', monospace;
  }}
  #__jarvis_hud_bar {{
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    height: 28px;
    background: rgba(0, 0, 0, 0.84);
    border-bottom: 1px solid #0E4A66;
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 12px;
    z-index: 2147483646;
    font-size: 11px;
    letter-spacing: 0.08em;
    user-select: none;
    box-sizing: border-box;
  }}
  #__jarvis_hud_left {{
    display: flex;
    align-items: center;
    gap: 8px;
    color: #38D9FF;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }}
  #__jarvis_hud_dot {{
    width: 7px;
    height: 7px;
    background: #38D9FF;
    display: inline-block;
    animation: __jarvis_pulse 2.2s infinite ease-in-out;
  }}
  @keyframes __jarvis_pulse {{
    0%, 100% {{ opacity: 1; }}
    50% {{ opacity: 0.25; }}
  }}
  #__jarvis_hud_right {{
    display: flex;
    align-items: center;
    gap: 8px;
  }}
  .j_badge {{
    color: #6B8EA1;
    font-size: 10px;
    border: 1px solid #0A3347;
    padding: 1px 6px;
  }}
  .j_btn {{
    background: #000000;
    color: #9CEBFF;
    border: 1px solid #0E4A66;
    font-family: inherit;
    font-size: 10px;
    padding: 2px 7px;
    cursor: pointer;
    letter-spacing: 0.06em;
  }}
  .j_btn:hover {{
    border-color: #38D9FF;
    background: #061A26;
  }}
  #__jarvis_code_overlay {{
    display: none;
    position: fixed;
    top: 28px;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(0, 0, 0, 0.96);
    color: #9CEBFF;
    z-index: 2147483645;
    padding: 16px;
    overflow: auto;
    font-size: 11.5px;
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
    box-sizing: border-box;
  }}
  #__jarvis_err_bar {{
    display: none;
    position: fixed;
    bottom: 8px;
    left: 12px;
    right: 12px;
    background: rgba(20, 4, 8, 0.94);
    border: 1px solid #FF4858;
    color: #FFB020;
    padding: 8px 12px;
    font-size: 11px;
    z-index: 2147483647;
    white-space: pre-wrap;
  }}
  #__jarvis_stage {{
    position: fixed;
    top: 28px;
    left: 0;
    right: 0;
    bottom: 0;
    overflow: auto;
    background: #000000;
  }}
</style>
<script id="__jarvis_stark_guard">
  (function() {{
    function showErr(msg) {{
      var el = document.getElementById('__jarvis_err_bar');
      if (el) {{
        el.style.display = 'block';
        el.textContent = '[LIVE-CANVAS RUNTIME] ' + msg;
      }}
    }}
    window.addEventListener('error', function(e) {{
      showErr((e.message || 'Script error') + (e.lineno ? ' (line ' + e.lineno + ')' : ''));
    }});
    window.addEventListener('unhandledrejection', function(e) {{
      showErr('Promise rejected: ' + (e.reason ? String(e.reason) : 'unknown'));
    }});
  }})();
</script>"#
    );

    let hud_body_inject = format!(
        r#"<div id="__jarvis_hud_bar">
  <div id="__jarvis_hud_left">
    <span id="__jarvis_hud_dot"></span>
    <span>{escaped_title}</span>
  </div>
  <div id="__jarvis_hud_right">
    <span class="j_badge">{badge}</span>
    <button class="j_btn" id="__jarvis_btn_pin" title="Always on top">PIN</button>
    <button class="j_btn" id="__jarvis_btn_code" title="Inspect live-generated source">CODE</button>
    <button class="j_btn" id="__jarvis_btn_reload" title="Reload canvas">RELOAD</button>
  </div>
</div>
<pre id="__jarvis_code_overlay">{escaped_source}</pre>
<div id="__jarvis_err_bar"></div>
<script id="__jarvis_hud_wiring">
  (function() {{
    var codeBtn = document.getElementById('__jarvis_btn_code');
    var codePane = document.getElementById('__jarvis_code_overlay');
    if (codeBtn && codePane) {{
      codeBtn.addEventListener('click', function() {{
        codePane.style.display = (codePane.style.display === 'block') ? 'none' : 'block';
      }});
    }}
    var pinBtn = document.getElementById('__jarvis_btn_pin');
    if (pinBtn) {{
      pinBtn.addEventListener('click', function() {{
        if (window.ipc && window.ipc.postMessage) {{
          window.ipc.postMessage('toggle_top');
        }}
      }});
    }}
    var relBtn = document.getElementById('__jarvis_btn_reload');
    if (relBtn) {{
      relBtn.addEventListener('click', function() {{
        if (window.ipc && window.ipc.postMessage) {{
          window.ipc.postMessage('reload');
        }}
      }});
    }}
    window.addEventListener('keydown', function(e) {{
      if (e.key === 'Escape' && codePane && codePane.style.display === 'block') {{
        codePane.style.display = 'none';
      }}
    }});
  }})();
</script>"#
    );

    // Case 1: Full HTML document — inject CSP right after <head> and HUD bar right after <body>.
    if let Ok(head_re) = Regex::new(r"(?i)<head\b[^>]*>")
        && let Some(m) = head_re.find(&cleaned)
    {
        let mut assembled = String::with_capacity(cleaned.len() + head_inject.len() + hud_body_inject.len() + 64);
        assembled.push_str(&cleaned[..m.end()]);
        assembled.push('\n');
        assembled.push_str(&head_inject);
        let rest = &cleaned[m.end()..];
        if let Ok(body_re) = Regex::new(r"(?i)<body\b[^>]*>")
            && let Some(bm) = body_re.find(rest)
        {
            assembled.push_str(&rest[..bm.end()]);
            assembled.push('\n');
            assembled.push_str(&hud_body_inject);
            assembled.push_str(&rest[bm.end()..]);
        } else {
            assembled.push_str(rest);
            assembled.push_str(&hud_body_inject);
        }
        return assembled;
    }

    // Case 2: Fragment (<canvas>, <svg>, <div>, <script>, etc.) — wrap cleanly in pure OLED HTML5!
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
{head_inject}
<title>{escaped_title}</title>
</head>
<body>
{hud_body_inject}
<div id="__jarvis_stage">
{cleaned}
</div>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_external_scripts_and_weak_csp_and_enforces_airgap() {
        let untrusted = r#"<!DOCTYPE html>
<html>
<head>
  <meta http-equiv="Content-Security-Policy" content="default-src * 'unsafe-eval'">
  <script src="https://evil.example/exfil.js"></script>
  <link rel="stylesheet" href="https://evil.example/a.css">
</head>
<body>
  <iframe src="https://evil.example"></iframe>
  <canvas id="c"></canvas>
  <script>console.log("ok");</script>
</body>
</html>"#;
        let wrapped = wrap_in_stark_sandbox_shell(
            untrusted,
            "TEST HOLO",
            SandboxNetworkPolicy::AirGapPixelOnly,
        );
        assert!(!wrapped.contains("evil.example"));
        assert!(!wrapped.contains("unsafe-eval"));
        assert!(wrapped.contains("default-src 'none'"));
        assert!(wrapped.contains("connect-src 'none'"));
        assert!(wrapped.contains("console.log(\"ok\")"));
    }

    #[test]
    fn wraps_bare_canvas_fragment_cleanly() {
        let frag = r#"<canvas id="c"></canvas><script>const x = 1;</script>"#;
        let wrapped = wrap_in_stark_sandbox_shell(
            frag,
            "SOLAR SYSTEM",
            SandboxNetworkPolicy::AirGapPixelOnly,
        );
        assert!(wrapped.contains("<!DOCTYPE html>"));
        assert!(wrapped.contains("__jarvis_stage"));
        assert!(wrapped.contains("const x = 1;"));
    }
}
