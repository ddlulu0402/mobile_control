import os, re, sys

dist_dir, out_path = sys.argv[1], sys.argv[2]

with open(f"{dist_dir}/index.html", "r", encoding="utf-8") as f:
    html = f.read()

def inline_script(m):
    src = m.group(1)
    path = os.path.join(dist_dir, src.lstrip('/'))
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            code = f.read()
        return f'<script type="module">{code}</script>'
    return m.group(0)

def inline_css(m):
    href = m.group(1)
    path = os.path.join(dist_dir, href.lstrip('/'))
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            css = f.read()
        return f'<style>{css}</style>'
    return m.group(0)

html = re.sub(r'<script[^>]*\stype="module"\s[^>]*src="([^"]+)"[^>]*></script>', inline_script, html)
html = re.sub(r'<script[^>]*\ssrc="([^"]+)"[^>]*type="module"[^>]*></script>', inline_script, html)
html = re.sub(r'<script type="module" src="([^"]+)"></script>', inline_script, html)
html = re.sub(r'<link[^>]*rel="stylesheet"[^>]*href="([^"]+)"[^>]*/?>', inline_css, html)

with open(out_path, "w", encoding="utf-8") as f:
    f.write(html)

size_kb = os.path.getsize(out_path) // 1024
print(f"✓ 生成 dashboard_final.html（{size_kb} KB）")
