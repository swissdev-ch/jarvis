//! Live-Coding Holographic Canvas Generator & Interactive Stark OLED Projections.
//!
//! Enables J.A.R.V.I.S. to dynamically write, sanitize, and project arbitrary animated &
//! interactive HTML5 Canvas / SVG / WebGL visualizations into isolated Zero-Trust OS windows
//! (`jarvis-holo-canvas.exe`) — working 100 % offline on local Ollama, on Home-LAN Gaming-PC
//! GPUs, or via Cloud BYOK.

use crate::actions::strip_think_tags;

/// Authoritative system prompt that instructs any local or cloud LLM to live-code
/// self-contained, 60 FPS pure-OLED `#000000` Iron-Man HUD interactive visualizations.
pub const LIVE_CANVAS_SYSTEM_PROMPT: &str = "\
You are J.A.R.V.I.S. LIVE HOLO-ENGINE. Your job is to live-code a complete, self-contained, \
interactive, 60 FPS animated HTML5 visualization for a pure OLED black (#000000) Iron-Man Stark HUD window.

STRICT OUTPUT RULES:
1. Output ONLY valid HTML starting with `<!DOCTYPE html>` and ending with `</html>`. No prose, no explanations, no markdown outside the HTML.
2. ZERO external dependencies: NO `<script src=...>`, NO CDNs, NO external CSS, NO external fonts, NO `fetch()` calls. Everything MUST run 100% offline with inline `<style>` and inline `<script>`.
3. PURE OLED IRON-MAN AESTHETIC:
   - Background MUST be `#000000` (pure black).
   - Palette: Stark Cyan `#38D9FF`, Ice Cyan `#9CEBFF`, Amber accent `#FFB020`, Hairline `#0E4A66`, Muted `#6B8EA1`, Text `#D6F4FF`.
   - Font: `'Cascadia Mono', Consolas, monospace`. Sharp technical edges (`border-radius: 0`), thin `1px solid #0E4A66` panels, NO chat bubbles, NO emojis, NO generic purple/pink AI gradients.
   - Leave at least `36px` clearance at the top (`top: 36px` or `padding-top: 36px`) for the J.A.R.V.I.S. window bar.
4. ANIMATION & INTERACTIVITY:
   - Use `<canvas>` (2D or WebGL) or animated `<svg>` driven by `requestAnimationFrame` with smooth physics/motion and crisp high-DPI (`window.devicePixelRatio`) scaling on `resize`.
   - Add real interactive controls: mouse hover/click/drag (e.g. orbit/zoom/inspect) AND compact dark HUD control strip (Play/Pause, Speed or parameter sliders, Reset) at the bottom.
   - Use technical labels, telemetry numbers, subtle coordinate grids, and glowing cyan strokes. Match the user's language (German if the request is in German, English otherwise).";

/// System prompt for iteratively refining an already-open live-coded Holo-Canvas window.
pub const LIVE_CANVAS_UPDATE_SYSTEM_PROMPT: &str = "\
You are J.A.R.V.I.S. LIVE HOLO-ENGINE modifying an existing interactive OLED HTML5 Canvas/SVG visualization.
Return the COMPLETE updated self-contained HTML starting with `<!DOCTYPE html>` and ending with `</html>`.
Keep pure OLED `#000000` background, Stark Cyan `#38D9FF` / Amber `#FFB020` aesthetics, ZERO external scripts/CDNs/fetch calls, and at least 36px top clearance.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveCanvasIntent {
    /// Create a brand-new live-coded interactive window for the requested topic.
    CreateNew { topic: String },
    /// Iteratively modify the currently active live-coded window.
    ModifyActive { instruction: String },
}

/// Detects natural-language or slash-command requests to live-code an animated visualization
/// in a new Holo-Window, or iteratively update an already-open live window.
#[must_use]
pub fn detect_live_canvas_intent(prompt: &str, has_active_canvas: bool) -> Option<LiveCanvasIntent> {
    let trimmed = prompt.trim();
    let lower = trimmed.to_lowercase();

    // Explicit slash commands
    for prefix in ["/canvas ", "/live ", "/animate ", "/viz ", "/draw ", "/sim "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let topic = rest.trim();
            if !topic.is_empty() {
                return Some(LiveCanvasIntent::CreateNew {
                    topic: topic.to_owned(),
                });
            }
        }
    }
    if let Some(rest) = trimmed.strip_prefix("/update ") {
        let instruction = rest.trim();
        if !instruction.is_empty() {
            return Some(if has_active_canvas {
                LiveCanvasIntent::ModifyActive {
                    instruction: instruction.to_owned(),
                }
            } else {
                LiveCanvasIntent::CreateNew {
                    topic: instruction.to_owned(),
                }
            });
        }
    }

    // Iterative follow-ups when a Live Canvas window is already open
    if has_active_canvas {
        let update_markers = [
            "ändere die animation",
            "aendere die animation",
            "ändere das fenster",
            "passe das fenster an",
            "im fenster hinzu",
            "zur animation hinzu",
            "mach die animation",
            "update the canvas",
            "update the animation",
            "modify the animation",
        ];
        if update_markers.iter().any(|m| lower.contains(m)) {
            return Some(LiveCanvasIntent::ModifyActive {
                instruction: trimmed.to_owned(),
            });
        }
    }

    // Natural German & English visual/animation/simulation requests
    let strong_visual_verbs = [
        "visualisiere",
        "visualisier",
        "animiere",
        "animier",
        "simuliere",
        "simulier",
        "erkläre mir visuell",
        "erklär mir visuell",
        "erklaere mir visuell",
        "visuell erklären",
        "visuell erklaeren",
        "visuell zeigen",
        "visuell darstellen",
        "grafisch erklären",
        "grafisch darstellen",
        "zeichne mir",
        "zeichne ein",
        "zeichne eine",
        "programmiere eine animation",
        "code mir eine animation",
        "code eine animation",
        "live-code",
        "live code",
        "visualize ",
        "explain visually",
        "animate ",
        "simulate ",
        "draw an animated",
        "build an interactive",
    ];
    if strong_visual_verbs.iter().any(|kw| lower.contains(kw)) {
        return Some(LiveCanvasIntent::CreateNew {
            topic: trimmed.to_owned(),
        });
    }

    let is_about_vision_model =
        lower.contains("visuelles modell") || lower.contains("vision modell") || lower.contains("vision-modell");

    let mentions_window_or_visual = lower.contains("neuen fenster")
        || lower.contains("neues fenster")
        || lower.contains("einem fenster")
        || lower.contains("new window")
        || lower.contains("animiert")
        || lower.contains("animation")
        || lower.contains("simulation")
        || lower.contains("3d modell")
        || lower.contains("3d-modell")
        || lower.contains("interaktiv")
        || lower.contains("diagramm")
        || lower.contains("zeitstrahl")
        || lower.contains("timeline")
        || (!is_about_vision_model && lower.contains("visuell"))
        || lower.contains("grafisch");

    let wants_display = lower.contains("zeig")
        || lower.contains("erklär")
        || lower.contains("erklaer")
        || lower.contains("stell")
        || lower.contains("mach")
        || lower.contains("erstell")
        || lower.contains("bau")
        || lower.contains("öffne")
        || lower.contains("oeffne")
        || lower.contains("show")
        || lower.contains("explain")
        || lower.contains("create")
        || lower.contains("render")
        || lower.contains("plot");

    if mentions_window_or_visual && wants_display {
        return Some(LiveCanvasIntent::CreateNew {
            topic: trimmed.to_owned(),
        });
    }

    None
}

/// Derives a crisp uppercase HUD window title from a user prompt.
#[must_use]
pub fn derive_canvas_title(topic: &str) -> String {
    let cleaned = topic
        .trim()
        .replace(['\n', '\r', '"'], " ")
        .split_whitespace()
        .take(6)
        .collect::<Vec<_>>()
        .join(" ");
    let mut clipped = cleaned;
    if clipped.len() > 42 {
        let mut idx = 42;
        while idx > 0 && !clipped.is_char_boundary(idx) {
            idx -= 1;
        }
        clipped.truncate(idx);
    }
    if clipped.is_empty() {
        "J.A.R.V.I.S. // LIVE PROJECTION".to_owned()
    } else {
        format!("J.A.R.V.I.S. // {}", clipped.to_uppercase())
    }
}

/// Extracts runnable HTML from raw LLM output (strips `<think>`, strips markdown code fences,
/// extracts `<!DOCTYPE html>...</html>` or `<html...</html>`, or wraps raw canvas/svg fragments).
#[must_use]
pub fn extract_and_sanitize_canvas_html(raw_reply: &str, fallback_title: &str) -> String {
    let no_think = strip_think_tags(raw_reply);

    // 1. Prefer fenced ```html ... ``` or ``` ... ``` block if present
    let candidate = if let Some(start) = no_think.find("```html") {
        let after = &no_think[start + "```html".len()..];
        after.find("```").map_or(after, |end| &after[..end]).trim()
    } else if let Some(start) = no_think.find("```") {
        let after = &no_think[start + 3..];
        // Skip optional language tag on same line
        let body = after.find('\n').map_or(after, |nl| &after[nl + 1..]);
        body.find("```").map_or(body, |end| &body[..end]).trim()
    } else {
        no_think.trim()
    };

    // 2. Slice out `<!DOCTYPE html> ... </html>` or `<html ... </html>` cleanly
    let lower = candidate.to_lowercase();
    if let Some(doc_start) = lower.find("<!doctype html").or_else(|| lower.find("<html")) {
        let slice = &candidate[doc_start..];
        let lower_slice = slice.to_lowercase();
        if let Some(end_pos) = lower_slice.rfind("</html>") {
            return slice[..end_pos + "</html>".len()].trim().to_owned();
        }
        return slice.trim().to_owned();
    }

    // 3. Accept direct HTML/SVG/Canvas/Script fragments
    if lower.contains("<canvas")
        || lower.contains("<svg")
        || lower.contains("<script")
        || lower.contains("<div")
    {
        return candidate.to_owned();
    }

    // 4. Graceful animated Stark HUD fallback if a tiny model answered in plain text
    let escaped_title = fallback_title
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let escaped_body = candidate
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<!DOCTYPE html>
<html lang="de"><head><style>
body {{ background:#000; color:#D6F4FF; font-family:'Cascadia Mono',Consolas,monospace; margin:0; padding:48px 24px 24px; overflow:auto; }}
.panel {{ border:1px solid #0E4A66; padding:18px; max-width:860px; margin:0 auto; background:rgba(4,16,24,0.65); }}
h2 {{ color:#38D9FF; font-size:14px; letter-spacing:0.12em; margin-top:0; }}
pre {{ white-space:pre-wrap; line-height:1.5; font-size:12.5px; color:#D6F4FF; }}
</style></head><body>
<div class="panel"><h2>{escaped_title}</h2><pre>{escaped_body}</pre></div>
</body></html>"#
    )
}

/// Builds an ultra-smooth interactive OpenStreetMap Slippy Map styled in Stark OLED `#000000`
/// Dark Cyan with pan/drag, mouse-wheel zoom, clickable landmarks, radar pulse, and live lat/lon readout.
#[must_use]
pub fn build_interactive_osm_map_html(
    city: &str,
    country: &str,
    lat: f64,
    lon: f64,
    zoom: u8,
    landmarks: &[(String, f32, f32)],
) -> String {
    let escaped_city = city
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let escaped_country = country
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let landmarks_json = serde_json::to_string(landmarks).unwrap_or_else(|_| "[]".to_owned());

    format!(
        r#"<!DOCTYPE html>
<html lang="de">
<head>
<style>
  html, body {{ margin:0; padding:0; width:100%; height:100%; background:#000000; overflow:hidden; font-family:'Cascadia Mono',Consolas,monospace; color:#D6F4FF; }}
  #map-wrap {{ position:fixed; top:28px; left:0; right:0; bottom:0; cursor:grab; background:#000000; overflow:hidden; }}
  #map-wrap:active {{ cursor:grabbing; }}
  #tile-layer {{
    position:absolute; inset:0;
  }}
  .tile {{ position:absolute; width:256px; height:256px; user-select:none; pointer-events:none; background:#000000; }}
  #hud-canvas {{ position:absolute; inset:0; pointer-events:none; }}
  #controls {{
    position:fixed; bottom:16px; left:16px; z-index:20;
    background:rgba(0,0,0,0.86); border:1px solid #0E4A66; padding:10px 14px;
    display:flex; gap:10px; align-items:center; font-size:11px;
  }}
  #coords {{
    position:fixed; bottom:16px; right:16px; z-index:20;
    background:rgba(0,0,0,0.86); border:1px solid #0E4A66; padding:10px 14px;
    font-size:11px; color:#38D9FF; letter-spacing:0.06em;
  }}
  button.ctrl {{
    background:#000; color:#9CEBFF; border:1px solid #0E4A66; padding:4px 10px;
    font-family:inherit; font-size:11px; cursor:pointer;
  }}
  button.ctrl:hover {{ border-color:#38D9FF; background:#061B28; }}
</style>
</head>
<body>
<div id="map-wrap">
  <div id="tile-layer"></div>
  <canvas id="hud-canvas"></canvas>
</div>
<div id="controls">
  <strong style="color:#38D9FF">{escaped_city}, {escaped_country}</strong>
  <button class="ctrl" id="btn-zi">ZOOM +</button>
  <button class="ctrl" id="btn-zo">ZOOM -</button>
  <button class="ctrl" id="btn-reset">CENTER</button>
  <span style="color:#6B8EA1">DRAG TO PAN · SCROLL TO ZOOM</span>
</div>
<div id="coords" id="coord-box">LAT {lat:.4} · LON {lon:.4} · Z{zoom}</div>

<script>
(function() {{
  const INIT_LAT = {lat};
  const INIT_LON = {lon};
  const INIT_ZOOM = {zoom};
  const LANDMARKS = {landmarks_json};

  let centerLat = INIT_LAT;
  let centerLon = INIT_LON;
  let zoom = INIT_ZOOM;
  const wrap = document.getElementById('map-wrap');
  const tileLayer = document.getElementById('tile-layer');
  const hud = document.getElementById('hud-canvas');
  const ctx = hud.getContext('2d');
  const coordsEl = document.getElementById('coords');
  const tileCache = new Map();

  function latLonToWorldPx(lat, lon, z) {{
    const scale = 256 * Math.pow(2, z);
    const x = (lon + 180) / 360 * scale;
    const sinLat = Math.sin(lat * Math.PI / 180);
    const y = (0.5 - Math.log((1 + sinLat) / (1 - sinLat)) / (4 * Math.PI)) * scale;
    return [x, y];
  }}

  function worldPxToLatLon(x, y, z) {{
    const scale = 256 * Math.pow(2, z);
    const lon = x / scale * 360 - 180;
    const n = Math.PI - 2 * Math.PI * y / scale;
    const lat = 180 / Math.PI * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n)));
    return [Math.max(-85, Math.min(85, lat)), lon];
  }}

  function renderTiles() {{
    const w = wrap.clientWidth;
    const h = wrap.clientHeight;
    const [cx, cy] = latLonToWorldPx(centerLat, centerLon, zoom);
    const left = cx - w / 2;
    const top = cy - h / 2;
    const minTx = Math.floor(left / 256);
    const maxTx = Math.floor((left + w) / 256);
    const minTy = Math.floor(top / 256);
    const maxTy = Math.floor((top + h) / 256);
    const maxTile = Math.pow(2, zoom);

    const needed = new Set();
    for (let ty = minTy; ty <= maxTy; ty++) {{
      if (ty < 0 || ty >= maxTile) continue;
      for (let tx = minTx; tx <= maxTx; tx++) {{
        const wrapTx = ((tx % maxTile) + maxTile) % maxTile;
        const key = `${{zoom}}/${{wrapTx}}/${{ty}}:${{tx}}`;
        needed.add(key);
        let img = tileCache.get(key);
        if (!img) {{
          img = document.createElement('img');
          img.className = 'tile';
          img.draggable = false;
          img.alt = '';
          img.onerror = () => {{ img.style.visibility = 'hidden'; }};
          img.src = `http://jarvistile.localhost/${{zoom}}/${{wrapTx}}/${{ty}}.png`;
          tileLayer.appendChild(img);
          tileCache.set(key, img);
        }}
        img.style.transform = `translate(${{Math.round(tx * 256 - left)}}px, ${{Math.round(ty * 256 - top)}}px)`;
      }}
    }}
    for (const [k, img] of tileCache.entries()) {{
      if (!needed.has(k)) {{
        img.remove();
        tileCache.delete(k);
      }}
    }}
    coordsEl.textContent = `LAT ${{centerLat.toFixed(4)}}° · LON ${{centerLon.toFixed(4)}}° · ZOOM ${{zoom}} · LIVE OSM`;
  }}

  let dragging = false, lastX = 0, lastY = 0;
  wrap.addEventListener('mousedown', (e) => {{ dragging = true; lastX = e.clientX; lastY = e.clientY; }});
  window.addEventListener('mouseup', () => {{ dragging = false; }});
  window.addEventListener('mousemove', (e) => {{
    if (!dragging) return;
    const dx = e.clientX - lastX;
    const dy = e.clientY - lastY;
    lastX = e.clientX; lastY = e.clientY;
    const [cx, cy] = latLonToWorldPx(centerLat, centerLon, zoom);
    const [nLat, nLon] = worldPxToLatLon(cx - dx, cy - dy, zoom);
    centerLat = nLat; centerLon = nLon;
    renderTiles();
  }});
  wrap.addEventListener('wheel', (e) => {{
    e.preventDefault();
    const next = Math.max(3, Math.min(18, zoom + (e.deltaY < 0 ? 1 : -1)));
    if (next !== zoom) {{ zoom = next; renderTiles(); }}
  }}, {{ passive: false }});

  document.getElementById('btn-zi').onclick = () => {{ zoom = Math.min(18, zoom + 1); renderTiles(); }};
  document.getElementById('btn-zo').onclick = () => {{ zoom = Math.max(3, zoom - 1); renderTiles(); }};
  document.getElementById('btn-reset').onclick = () => {{ centerLat = INIT_LAT; centerLon = INIT_LON; zoom = INIT_ZOOM; renderTiles(); }};

  function resize() {{
    const dpr = window.devicePixelRatio || 1;
    hud.width = wrap.clientWidth * dpr;
    hud.height = wrap.clientHeight * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    renderTiles();
  }}
  window.addEventListener('resize', resize);
  resize();

  function drawHud(ts) {{
    const t = ts * 0.001;
    const w = wrap.clientWidth;
    const h = wrap.clientHeight;
    ctx.clearRect(0, 0, w, h);

    // Subtle Stark tactical crosshair & animated radar sweep
    const mx = w * 0.5, my = h * 0.5;
    ctx.strokeStyle = 'rgba(56, 217, 255, 0.25)';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(mx - 26, my); ctx.lineTo(mx - 8, my);
    ctx.moveTo(mx + 8, my); ctx.lineTo(mx + 26, my);
    ctx.moveTo(mx, my - 26); ctx.lineTo(mx, my - 8);
    ctx.moveTo(mx, my + 8); ctx.lineTo(mx, my + 26);
    ctx.stroke();

    const pulse = (t * 48) % 140;
    ctx.strokeStyle = `rgba(56, 217, 255, ${{Math.max(0, 0.45 - pulse / 310)}})`;
    ctx.beginPath();
    ctx.arc(mx, my, 12 + pulse, 0, Math.PI * 2);
    ctx.stroke();

    // Target pin at initial city coordinates
    const [cx, cy] = latLonToWorldPx(centerLat, centerLon, zoom);
    const [tx, ty] = latLonToWorldPx(INIT_LAT, INIT_LON, zoom);
    const px = mx + (tx - cx);
    const py = my + (ty - cy);
    ctx.strokeStyle = '#FFB020';
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.arc(px, py, 7, 0, Math.PI * 2);
    ctx.stroke();
    ctx.fillStyle = '#FFB020';
    ctx.font = '11px Consolas, monospace';
    ctx.fillText('{escaped_city}'.toUpperCase(), px + 11, py + 4);

    // Subtle scanline
    const scanY = (t * 55) % h;
    ctx.strokeStyle = 'rgba(56, 217, 255, 0.08)';
    ctx.beginPath(); ctx.moveTo(0, scanY); ctx.lineTo(w, scanY); ctx.stroke();

    requestAnimationFrame(drawHud);
  }}
  requestAnimationFrame(drawHud);
}})();
</script>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_german_and_english_live_canvas_intents() {
        assert!(matches!(
            detect_live_canvas_intent("Zeig mir ein animiertes Sonnensystem in einem neuen Fenster", false),
            Some(LiveCanvasIntent::CreateNew { .. })
        ));
        assert!(matches!(
            detect_live_canvas_intent("Visualisiere einen 4-Takt-Motor animiert", false),
            Some(LiveCanvasIntent::CreateNew { .. })
        ));
        assert!(matches!(
            detect_live_canvas_intent("/canvas Quicksort Animation", false),
            Some(LiveCanvasIntent::CreateNew { .. })
        ));
        assert!(matches!(
            detect_live_canvas_intent("Ändere die Animation: mach die Planeten schneller", true),
            Some(LiveCanvasIntent::ModifyActive { .. })
        ));
        assert!(matches!(
            detect_live_canvas_intent("Erkläre mir visuell, wie der Angriff von der USA auf Kuba ablief.", false),
            Some(LiveCanvasIntent::CreateNew { .. })
        ));
        assert!(detect_live_canvas_intent("Wie spät ist es?", false).is_none());
    }

    #[test]
    fn extracts_html_from_fenced_and_thought_wrapped_output() {
        let raw = "<think>Planning canvas...</think>\n```html\n<!DOCTYPE html><html><body><canvas id='c'></canvas></body></html>\n```";
        let extracted = extract_and_sanitize_canvas_html(raw, "TEST");
        assert!(extracted.starts_with("<!DOCTYPE html>"));
        assert!(extracted.ends_with("</html>"));
        assert!(!extracted.contains("<think>"));
    }
}
