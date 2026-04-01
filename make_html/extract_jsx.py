import re, sys

src, out = sys.argv[1], sys.argv[2]

with open(src, "r", encoding="utf-8") as f:
    html = f.read()

m = re.search(r'<script type="text/babel">(.*?)</script>', html, re.DOTALL)
if not m:
    print("错误：找不到 babel script 块")
    sys.exit(1)

jsx = m.group(1)
# 去掉末尾的 ReactDOM.createRoot（main.jsx 里处理）
jsx = re.sub(r'\nReactDOM\.createRoot.*', '', jsx, flags=re.DOTALL).rstrip()
# 去掉原有的 React 解构赋值
jsx = re.sub(r'const\s*\{[^}]+\}\s*=\s*React\s*;?\n', '', jsx)

with open(out, "w", encoding="utf-8") as f:
    f.write("import React, { useState, useEffect, useRef, useCallback } from 'react'\n\n")
    f.write(jsx)
    f.write("\n")

print("✓ App.jsx 提取完成")
