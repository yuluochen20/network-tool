# -*- coding: utf-8 -*-
"""从生成的源图制作多尺寸 app_icon.ico（圆角、四角透明）。"""
from PIL import Image, ImageDraw

SRC = "icon_src.png"
OUT_ICO = "app_icon.ico"
SIZES = [16, 24, 32, 48, 64, 128, 256]
N = 256

im = Image.open(SRC).convert("RGBA").resize((N, N), Image.LANCZOS)

# 圆角遮罩
mask = Image.new("L", (N, N), 0)
d = ImageDraw.Draw(mask)
radius = int(N * 0.22)
d.rounded_rectangle([0, 0, N - 1, N - 1], radius=radius, fill=255)
im.putalpha(mask)

# 导出 256 预览
im.save("icon_preview.png")

# 多尺寸 ico
base = im.copy()
base.save(OUT_ICO, format="ICO", sizes=[(s, s) for s in SIZES])
print("ICO saved:", OUT_ICO)

# 校验帧
chk = Image.open(OUT_ICO)
i = 0
while True:
    try:
        chk.seek(i)
        print(i, chk.size)
        i += 1
    except EOFError:
        break
