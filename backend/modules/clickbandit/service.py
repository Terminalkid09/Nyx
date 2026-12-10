import html
import math
import re
from urllib.parse import urlparse


class ClickbanditService:
    def generate_poc(self, target_url: str, layers: list[dict], config: dict) -> str:
        opacity_cycle = [0.1, 0.5, 1.0]
        layers_html = ""
        for i, layer in enumerate(layers):
            url = _safe_frame_url(layer.get("url", ""))
            opacity = _number(layer.get("opacity", 1.0), 1.0)
            pos = layer.get("position", {})
            size = layer.get("size", {})
            label = html.escape(str(layer.get("label", f"Layer {i + 1}")), quote=True)
            x = _number(pos.get("x", 0), 0)
            y = _number(pos.get("y", 0), 0)
            w = _number(size.get("width", 300), 300)
            h = _number(size.get("height", 200), 200)

            layers_html += f"""
    <div class="layer" id="layer-{i}" style="position:absolute;left:{x}px;top:{y}px;width:{w}px;height:{h}px;opacity:{opacity};z-index:{i + 1}">
        <iframe src="{url}" width="{w}" height="{h}" style="border:2px solid #888;border-radius:4px"></iframe>
        <div class="layer-label">{label}</div>
    </div>"""

        document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src http: https: data:; frame-src http: https:">
<title>Nyx Clickbandit POC - {html.escape(str(target_url), quote=True)}</title>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family:'Segoe UI',Tahoma,sans-serif; background:#1a1a2e; color:#e0e0e0; }}
.banner {{ background:#16213e; padding:12px 20px; display:flex; align-items:center; justify-content:space-between; border-bottom:2px solid #0f3460; }}
.banner h1 {{ font-size:16px; color:#e94560; }}
.banner .controls {{ display:flex; gap:8px; }}
.banner button {{ background:#0f3460; color:#e0e0e0; border:none; padding:6px 14px; border-radius:4px; cursor:pointer; font-size:12px; }}
.banner button:hover {{ background:#533483; }}
.instructions {{ padding:12px 20px; background:#1a1a2e; font-size:12px; color:#aaa; border-bottom:1px solid #16213e; }}
.preview {{ position:relative; width:100%; min-height:600px; overflow:auto; padding:20px; }}
.layer-label {{ position:absolute; top:-18px; left:4px; font-size:10px; color:#e94560; background:rgba(22,33,62,0.85); padding:1px 6px; border-radius:3px; white-space:nowrap; }}
.layer:hover {{ outline:2px dashed #e94560; }}
</style>
</head>
<body>
<div class="banner">
    <h1>Nyx Clickbandit POC</h1>
    <div class="controls">
        <button id="toggleOpacity">Toggle Opacity</button>
        <button id="toggleAll">Show/Hide All</button>
    </div>
</div>
<div class="instructions">
    <strong>Target:</strong> {html.escape(str(target_url), quote=True)} &mdash; Proof-of-Concept for clickjacking vulnerability.
    Use "Toggle Opacity" to cycle between 0.1, 0.5, and 1.0 opacity.
    Use "Show/Hide All" to toggle visibility of all layers.
</div>
<div class="preview" id="preview">
{layers_html}
</div>
<script>
(function() {{
    var opacityIndex = 1;
    var visible = true;
    var opacityValues = [0.1, 0.5, 1.0];
    var layers = document.querySelectorAll('.layer');

    document.getElementById('toggleOpacity').addEventListener('click', function() {{
        opacityIndex = (opacityIndex + 1) % opacityValues.length;
        var val = opacityValues[opacityIndex];
        layers.forEach(function(l) {{ l.style.opacity = val; }});
    }});

    document.getElementById('toggleAll').addEventListener('click', function() {{
        visible = !visible;
        var val = visible ? '' : 'none';
        layers.forEach(function(l) {{ l.style.display = val; }});
    }});
}})();
</script>
</body>
</html>"""
        return document

    def validate_url(self, url: str) -> bool:
        try:
            parsed = urlparse(url)
            return parsed.scheme in ("http", "https") and bool(parsed.netloc)
        except Exception:
            return False


def _safe_frame_url(value) -> str:
    """Only http(s) frames; escaping alone does not neutralize javascript:."""
    try:
        parsed = urlparse(str(value))
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return "about:blank"
    except (TypeError, ValueError):
        return "about:blank"
    return html.escape(str(value), quote=True)


def _number(value, default: float) -> str:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = default
    if not math.isfinite(number):
        number = default
    return str(int(number)) if number.is_integer() else f"{number:g}"
