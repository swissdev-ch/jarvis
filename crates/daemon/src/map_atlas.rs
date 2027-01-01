//! Real OpenStreetMap Tile Map Projection + Stark OLED Dark-Cyan Stylizer + Offline Cache.
//!
//! - In `OnlineExplicit` mode: resolves ANY city/place worldwide via OSM Nominatim, fetches a
//!   3×3 grid of real OpenStreetMap street tiles (`768×768` px), transforms them into an authentic
//!   pure-black OLED Stark Cyan holographic street map, and caches the resulting PNG locally in
//!   `data/map_tiles/`.
//! - In `OfflineLocked` mode: loads any cached real OSM map PNG from disk (zero network!), or
//!   falls back cleanly with exact coordinates and a 1-click `[OPEN IN BROWSER]` URL.

use std::f64::consts::PI;
use std::path::Path;
use std::time::Duration;

use image::{ImageBuffer, Rgba, RgbaImage};
use jarvis_core::{MapLandmark, MapLocationPayload, NetworkMode};
use serde::Deserialize;

/// Resolves a city query and (if `OnlineExplicit` or cached) produces a REAL 768×768 Stark-styled
/// OpenStreetMap street-map PNG on disk!
pub async fn resolve_city_map(
    query: &str,
    zoom_override: Option<u8>,
    mode: NetworkMode,
    cache_dir: &Path,
) -> Option<MapLocationPayload> {
    let zoom = zoom_override.unwrap_or(12).clamp(3, 17);

    // 1. Resolve coordinates (offline known cities first for speed, else Nominatim in ONLINE mode)
    let mut payload = if let Some(local) = lookup_offline_city(query) {
        local
    } else if mode == NetworkMode::OnlineExplicit {
        lookup_nominatim_online(query).await?
    } else {
        return None;
    };

    payload.zoom = zoom;
    payload.openstreetmap_url = format!(
        "https://www.openstreetmap.org/#map={zoom}/{:.5}/{:.5}",
        payload.lat, payload.lon
    );

    // 2. Check cached real OSM composite tile PNG or fetch live if `OnlineExplicit`
    let (cx, cy) = lat_lon_to_tile(payload.lat, payload.lon, zoom);
    let tile_file = cache_dir.join(format!("osm_z{zoom}_x{cx}_y{cy}.png"));

    if tile_file.exists() {
        payload.tile_png_path = Some(tile_file.display().to_string());
        payload.source = format!("REAL OSM TILES (CACHED z={zoom})");
    } else if mode == NetworkMode::OnlineExplicit {
        if fetch_and_stylize_osm_3x3(cx, cy, zoom, &tile_file)
            .await
            .is_ok()
        {
            payload.tile_png_path = Some(tile_file.display().to_string());
            payload.source = format!("LIVE OPENSTREETMAP TILES (z={zoom})");
        }
    } else {
        payload.source = "AIR-GAP ACTIVE — SWITCH TO ONLINE FOR LIVE OSM TILES".to_owned();
    }

    Some(payload)
}

fn lat_lon_to_tile(lat: f64, lon: f64, zoom: u8) -> (i32, i32) {
    let n = f64::from(1u32 << zoom);
    let x = ((lon + 180.0_f64) / 360.0_f64 * n).floor() as i32;
    let lat_rad = lat.to_radians();
    let y = ((1.0_f64 - (lat_rad.tan() + 1.0_f64 / lat_rad.cos()).ln() / PI) / 2.0_f64 * n)
        .floor() as i32;
    (x, y)
}

/// Downloads a 3×3 OpenStreetMap tile grid around `(cx, cy, zoom)` and applies a Stark OLED
/// pure-black / glowing-cyan holographic filter onto the pixels.
async fn fetch_and_stylize_osm_3x3(
    cx: i32,
    cy: i32,
    zoom: u8,
    dest_png: &Path,
) -> anyhow::Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent("JARVIS-LocalHUD/0.2 (https://github.com/swissdev-ch/jarvis)")
        .build()?;

    let max_tile = (1i32 << zoom) - 1;
    let mut composite: RgbaImage = ImageBuffer::from_pixel(768, 768, Rgba([0, 0, 0, 255]));

    for dy in -1..=1 {
        for dx in -1..=1 {
            let tx = (cx + dx).rem_euclid(max_tile + 1);
            let ty = (cy + dy).clamp(0, max_tile);
            let url = format!("https://tile.openstreetmap.org/{zoom}/{tx}/{ty}.png");
            let resp = client.get(&url).send().await?.error_for_status()?;
            let bytes = resp.bytes().await?;
            let tile_img = image::load_from_memory(&bytes)?.to_rgba8();

            let off_x = ((dx + 1) * 256) as u32;
            let off_y = ((dy + 1) * 256) as u32;

            for (px, py, pixel) in tile_img.enumerate_pixels() {
                if px < 256 && py < 256 {
                    composite.put_pixel(off_x + px, off_y + py, stark_oled_stylize(*pixel));
                }
            }
        }
    }

    if let Some(parent) = dest_png.parent() {
        std::fs::create_dir_all(parent)?;
    }
    composite.save(dest_png)?;
    Ok(())
}

/// Converts standard bright OpenStreetMap pixels into crisp pure-black OLED Stark Cyan/Blue style!
fn stark_oled_stylize(px: Rgba<u8>) -> Rgba<u8> {
    let [r, g, b, _] = px.0;
    let rf = f32::from(r) / 255.0_f32;
    let gf = f32::from(g) / 255.0_f32;
    let bf = f32::from(b) / 255.0_f32;

    // Detect OpenStreetMap water blue (b noticeably higher than r)
    if bf > rf + 0.10_f32 && bf > 0.65_f32 {
        return Rgba([4, 34, 54, 255]);
    }

    // Invert luminance so light map background becomes pure OLED black and roads/labels glow Cyan!
    let luma = 0.299_f32 * rf + 0.587_f32 * gf + 0.114_f32 * bf;
    let inv = (1.0_f32 - luma).clamp(0.0_f32, 1.0_f32);
    // Boost contrast cleanly so land stays near #000000 and streets pop sharply
    let sig = if inv < 0.14_f32 {
        0.0_f32
    } else {
        ((inv - 0.14_f32) / 0.86_f32).powf(0.85_f32)
    };

    // Highlight major orange/yellow highways in subtle warm Stark Amber
    let is_highway = rf > 0.82_f32 && gf > 0.50_f32 && bf < 0.55_f32;
    if is_highway {
        return Rgba([
            (sig * 245.0_f32).min(255.0_f32) as u8,
            (sig * 170.0_f32).min(255.0_f32) as u8,
            (sig * 40.0_f32).min(255.0_f32) as u8,
            255,
        ]);
    }

    Rgba([
        (sig * 55.0_f32).min(255.0_f32) as u8,
        (sig * 215.0_f32).min(255.0_f32) as u8,
        (sig * 255.0_f32).min(255.0_f32) as u8,
        255,
    ])
}

#[must_use]
pub fn lookup_offline_city(query: &str) -> Option<MapLocationPayload> {
    let lower = query.trim().to_lowercase();
    if lower.contains("london") {
        return Some(MapLocationPayload::default());
    }
    if lower.contains("zürich") || lower.contains("zurich") || lower.contains("zuerich") {
        return Some(MapLocationPayload {
            city: "Zürich".to_owned(),
            country: "Switzerland".to_owned(),
            lat: 47.3769_f64,
            lon: 8.5417_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/47.3769/8.5417".to_owned(),
            landmarks: vec![
                MapLandmark { label: "HAUPTBAHNHOF".to_owned(), dx: -0.04, dy: -0.08 },
                MapLandmark { label: "ETH ZÜRICH".to_owned(), dx: 0.14, dy: -0.10 },
                MapLandmark { label: "BELLEVUE / SEE".to_owned(), dx: 0.08, dy: 0.16 },
            ],
            waterway_path: vec![
                [-0.65, -0.45], [-0.30, -0.25], [-0.04, -0.08], [0.05, 0.14], [0.28, 0.62],
            ],
        });
    }
    if lower.contains("bern") {
        return Some(MapLocationPayload {
            city: "Bern".to_owned(),
            country: "Switzerland".to_owned(),
            lat: 46.9480_f64,
            lon: 7.4474_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/46.9480/7.4474".to_owned(),
            landmarks: vec![MapLandmark { label: "BUNDESHAUS".to_owned(), dx: -0.06, dy: 0.06 }],
            waterway_path: Vec::new(),
        });
    }
    if lower.contains("basel") {
        return Some(MapLocationPayload {
            city: "Basel".to_owned(),
            country: "Switzerland".to_owned(),
            lat: 47.5596_f64,
            lon: 7.5886_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/47.5596/7.5886".to_owned(),
            landmarks: vec![MapLandmark { label: "MÜNSTER".to_owned(), dx: 0.02, dy: 0.04 }],
            waterway_path: Vec::new(),
        });
    }
    if lower.contains("berlin") {
        return Some(MapLocationPayload {
            city: "Berlin".to_owned(),
            country: "Germany".to_owned(),
            lat: 52.5200_f64,
            lon: 13.4050_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/52.5200/13.4050".to_owned(),
            landmarks: vec![MapLandmark { label: "BRANDENBURGER TOR".to_owned(), dx: -0.18, dy: 0.04 }],
            waterway_path: Vec::new(),
        });
    }
    if lower.contains("paris") {
        return Some(MapLocationPayload {
            city: "Paris".to_owned(),
            country: "France".to_owned(),
            lat: 48.8566_f64,
            lon: 2.3522_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/48.8566/2.3522".to_owned(),
            landmarks: vec![MapLandmark { label: "EIFFEL TOWER".to_owned(), dx: -0.34, dy: 0.06 }],
            waterway_path: Vec::new(),
        });
    }
    if lower.contains("new york") || lower.contains("manhattan") {
        return Some(MapLocationPayload {
            city: "New York".to_owned(),
            country: "United States".to_owned(),
            lat: 40.7128_f64,
            lon: -74.0060_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/40.7128/-74.0060".to_owned(),
            landmarks: vec![MapLandmark { label: "MIDTOWN".to_owned(), dx: 0.04, dy: -0.22 }],
            waterway_path: Vec::new(),
        });
    }
    if lower.contains("tokio") || lower.contains("tokyo") {
        return Some(MapLocationPayload {
            city: "Tokyo".to_owned(),
            country: "Japan".to_owned(),
            lat: 35.6762_f64,
            lon: 139.6503_f64,
            zoom: 12,
            source: "OFFLINE ATLAS".to_owned(),
            tile_png_path: None,
            openstreetmap_url: "https://www.openstreetmap.org/#map=12/35.6762/139.6503".to_owned(),
            landmarks: vec![MapLandmark { label: "SHIBUYA".to_owned(), dx: -0.28, dy: 0.12 }],
            waterway_path: Vec::new(),
        });
    }
    None
}

/// Extracts a requested city name from natural German/English prompts.
#[must_use]
pub fn extract_map_city_intent(prompt: &str) -> Option<String> {
    let lower = prompt.to_lowercase();
    let is_map_request = lower.contains("karte")
        || lower.contains("kartefon")
        || lower.contains("map of")
        || lower.contains("map ")
        || lower.starts_with("/map ");
    if !is_map_request {
        return None;
    }

    for marker in [
        "/map ",
        "karte von ",
        "kartefon ",
        "karte für ",
        "map of ",
        "map ",
    ] {
        if let Some(pos) = lower.find(marker) {
            let after = &lower[pos + marker.len()..];
            let stripped = after
                .replace("in google maps", "")
                .replace("auf google maps", "")
                .replace("google maps", "")
                .replace("im browser", "")
                .replace("in meinem browser", "")
                .replace("in the browser", "")
                .replace("in browser", "")
                .replace("öffnen", "")
                .replace("oeffnen", "")
                .replace("anzeigen", "")
                .replace("zeigen", "");
            let cleaned = stripped
                .trim()
                .trim_end_matches(['.', '!', '?', ',', ';', '"'])
                .trim();
            if !cleaned.is_empty() {
                return Some(title_case_city(cleaned));
            }
        }
    }

    for known in [
        "London", "Zürich", "Zurich", "Bern", "Basel", "Berlin", "Paris", "New York", "Tokyo",
        "Tokio",
    ] {
        if lower.contains(&known.to_lowercase()) {
            return Some(known.to_owned());
        }
    }
    None
}

fn title_case_city(raw: &str) -> String {
    raw.split_whitespace()
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Deserialize)]
struct NominatimHit {
    display_name: String,
    lat: String,
    lon: String,
}

async fn lookup_nominatim_online(query: &str) -> Option<MapLocationPayload> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("JARVIS-LocalHUD/0.2 (https://github.com/swissdev-ch/jarvis)")
        .build()
        .ok()?;
    let url = format!(
        "https://nominatim.openstreetmap.org/search?format=json&limit=1&q={}",
        url::form_urlencoded::byte_serialize(query.as_bytes()).collect::<String>()
    );
    let hits: Vec<NominatimHit> = client.get(url).send().await.ok()?.json().await.ok()?;
    let first = hits.into_iter().next()?;
    let lat = first.lat.parse::<f64>().ok()?;
    let lon = first.lon.parse::<f64>().ok()?;
    let mut parts = first.display_name.split(',').map(str::trim);
    let city = parts.next().unwrap_or(query).to_owned();
    let country = first
        .display_name
        .split(',')
        .next_back()
        .map_or("Online Geocode", str::trim)
        .to_owned();

    Some(MapLocationPayload {
        city: city.clone(),
        country,
        lat,
        lon,
        zoom: 12,
        source: "ONLINE OSM NOMINATIM".to_owned(),
        tile_png_path: None,
        openstreetmap_url: format!("https://www.openstreetmap.org/#map=12/{lat:.5}/{lon:.5}"),
        landmarks: vec![MapLandmark {
            label: city.to_ascii_uppercase(),
            dx: 0.0,
            dy: 0.0,
        }],
        waterway_path: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_city_even_from_german_stt_variation() {
        assert_eq!(
            extract_map_city_intent("Zeig mir eine Karte von London.").as_deref(),
            Some("London")
        );
        assert_eq!(
            extract_map_city_intent("Tagg i mir en kartefon London.").as_deref(),
            Some("London")
        );
        assert_eq!(
            extract_map_city_intent("Show me a map of New York!").as_deref(),
            Some("New York")
        );
    }

    #[test]
    fn tile_math_maps_london_correctly() {
        let (x, y) = lat_lon_to_tile(51.5074, -0.1278, 12);
        assert_eq!((x, y), (2046, 1362));
    }
}
