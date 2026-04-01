#!/bin/bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$SCRIPT_DIR/dashboard_ori.html"

if [ ! -f "$SRC" ]; then
  SRC="$SCRIPT_DIR/dashboard.html"
  if [ ! -f "$SRC" ]; then
    echo "错误：找不到 dashboard_ori.html 或 dashboard.html"
    exit 1
  fi
fi
echo "使用源文件：$SRC"

TMP="$SCRIPT_DIR/_vite_build_tmp"
rm -rf "$TMP"
mkdir -p "$TMP/src"

echo "=== 创建临时 Vite 项目 ==="

cat > "$TMP/package.json" << 'PKGJSON'
{
  "name": "dashboard-build",
  "private": true,
  "version": "1.0.0",
  "type": "module",
  "scripts": { "build": "vite build" },
  "dependencies": { "react": "^18.3.1", "react-dom": "^18.3.1" },
  "devDependencies": {
    "vite": "^5.4.0",
    "@vitejs/plugin-react": "^4.3.0",
    "tailwindcss": "^3.4.0",
    "autoprefixer": "^10.4.0",
    "postcss": "^8.4.0"
  }
}
PKGJSON

cat > "$TMP/vite.config.js" << 'VITECFG'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist' }
})
VITECFG

cat > "$TMP/tailwind.config.js" << 'TWCFG'
export default {
  content: ["./src/**/*.{js,jsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
        mono: ['Fira Code', 'monospace'],
      },
    }
  },
  plugins: []
}
TWCFG

cat > "$TMP/postcss.config.js" << 'PCCFG'
export default { plugins: { tailwindcss: {}, autoprefixer: {} } }
PCCFG

cat > "$TMP/index.html" << 'IDXHTML'
<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AI Agent 渗透测试平台</title>
  <link href="https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;600&family=Inter:wght@300;400;500;600;700&display=swap" rel="stylesheet">
</head>
<body>
  <div id="root"></div>
  <script type="module" src="/src/main.jsx"></script>
</body>
</html>
IDXHTML

cat > "$TMP/src/index.css" << 'CSS'
@tailwind base;
@tailwind components;
@tailwind utilities;

* { box-sizing: border-box; }
body { margin: 0; background: #F1F5F9; min-width: 1280px; }
::-webkit-scrollbar { width: 5px; height: 5px; }
::-webkit-scrollbar-track { background: #F1F5F9; }
::-webkit-scrollbar-thumb { background: #C7D2FE; border-radius: 10px; }
::-webkit-scrollbar-thumb:hover { background: #818CF8; }
.typewriter { border-right: 2px solid #6366F1; animation: blink 0.7s step-end infinite; }
@keyframes blink { 0%, 100% { border-color: transparent; } 50% { border-color: #6366F1; } }
.msg-enter { animation: slideIn 0.35s ease-out both; }
@keyframes slideIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
.tool-card { transition: all 0.2s ease; }
.tool-card:hover { box-shadow: 0 4px 16px rgba(99,102,241,0.12); }
.alert-glow { box-shadow: 0 0 0 3px rgba(239,68,68,0.25), 0 4px 20px rgba(239,68,68,0.2); animation: alertPulse 1.5s ease-in-out infinite; }
@keyframes alertPulse { 0%, 100% { box-shadow: 0 0 0 3px rgba(239,68,68,0.25); } 50% { box-shadow: 0 0 0 6px rgba(239,68,68,0.15); } }
.log-line { animation: fadeIn 0.2s ease-out both; }
@keyframes fadeIn { from { opacity: 0; transform: translateX(-4px); } to { opacity: 1; transform: translateX(0); } }
.section-header { letter-spacing: 0.08em; }
CSS

cat > "$TMP/src/main.jsx" << 'MAINJSX'
import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'

ReactDOM.createRoot(document.getElementById('root')).render(<App />)
MAINJSX

echo "=== 提取 JSX 代码 ==="
python3 "$SCRIPT_DIR/extract_jsx.py" "$SRC" "$TMP/src/App.jsx"

echo "=== 安装依赖 ==="
cd "$TMP"
npm install --silent

echo "=== Vite 构建 ==="
npm run build

echo "=== 合并为单个 HTML ==="
python3 "$SCRIPT_DIR/merge_html.py" "$TMP/dist" "$SCRIPT_DIR/dashboard_final.html"

echo "=== 清理临时文件 ==="
rm -rf "$TMP"

echo ""
echo "✅ 完成！输出：dashboard_final.html"
echo "   直接浏览器打开，无需联网，极速加载！"
