# -*- coding: utf-8 -*-
"""生成打印机共享修复器的图标：蓝底圆角 + 白色打印机 + 绿色对勾"""
from PIL import Image, ImageDraw

BLUE_TOP = (32, 122, 214)
BLUE_BOT = (12, 70, 150)
GREEN = (46, 190, 96)
WHITE = (255, 255, 255)
PAPER = (232, 240, 250)
INK = (18, 46, 80)


def rounded_bg(size, radius_ratio=0.22):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    # 垂直渐变
    grad = Image.new("RGBA", (1, size))
    for y in range(size):
        t = y / max(1, size - 1)
        grad.putpixel((0, y), (
            int(BLUE_TOP[0] + (BLUE_BOT[0] - BLUE_TOP[0]) * t),
            int(BLUE_TOP[1] + (BLUE_BOT[1] - BLUE_TOP[1]) * t),
            int(BLUE_TOP[2] + (BLUE_BOT[2] - BLUE_TOP[2]) * t),
            255))
    grad = grad.resize((size, size))
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    r = int(size * radius_ratio)
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=r, fill=255)
    img.paste(grad, (0, 0), mask)
    return img


def draw_printer(d, size, simple=False):
    """坐标全部按 256 设计，按 size/256 缩放"""
    s = size / 256.0

    def R(x0, y0, x1, y1, rad=0):
        box = [x0 * s, y0 * s, x1 * s, y1 * s]
        if rad:
            d.rounded_rectangle(box, radius=max(1, int(rad * s)), fill=WHITE)
        else:
            d.rectangle(box, fill=WHITE)

    if simple:
        # 16px 简化：盖 + 机身 + 纸，去掉所有小细节
        R(56, 40, 200, 88, 8)                # 盖
        R(26, 86, 230, 180, 12)             # 机身
        d.rectangle([40 * s, 126 * s, 216 * s, 152 * s], fill=(26, 96, 172))  # 出纸口
        d.rounded_rectangle([62 * s, 152 * s, 192 * s, 240 * s],
                            radius=max(1, int(7 * s)), fill=(198, 216, 240))  # 纸
        return

    # 顶盖（进纸）
    R(60, 44, 196, 92, 10)
    # 机身（与顶盖之间留一道底色缝，层次才出来）
    R(34, 100, 222, 190, 18)
    # 出纸口
    d.rounded_rectangle([52 * s, 128 * s, 204 * s, 152 * s],
                        radius=max(1, int(6 * s)), fill=(26, 96, 172))
    # 纸张
    d.rounded_rectangle([76 * s, 146 * s, 180 * s, 240 * s],
                        radius=max(1, int(8 * s)), fill=PAPER)
    # 纸面文字线
    for i, y in enumerate((174, 196, 218)):
        if y < 236:
            d.rectangle([94 * s, y * s, (150 if i == 2 else 164) * s, (y + 7) * s], fill=(150, 176, 205))


def draw_check(img, size):
    s = size / 256.0
    d = ImageDraw.Draw(img)
    # 对勾加一个圆角底盘，保证小尺寸也能认出
    cx0, cy0, cx1, cy1 = 168 * s, 158 * s, 248 * s, 238 * s
    d.rounded_rectangle([cx0, cy0, cx1, cy1], radius=max(2, int(14 * s)), fill=GREEN)
    pts = [(186 * s, 200 * s), (206 * s, 220 * s), (232 * s, 182 * s)]
    w = max(2, int(9 * s))
    d.line(pts, fill=WHITE, width=w, joint="curve")


def make(size):
    img = rounded_bg(size)
    d = ImageDraw.Draw(img)
    draw_printer(d, size, simple=(size <= 20))
    draw_check(img, size)
    return img


sizes = [256, 128, 96, 64, 48, 32, 24, 16]
imgs = [make(s) for s in sizes]
big = imgs[0].resize((512, 512), Image.LANCZOS)
big.save("preview_icon.png")
imgs[0].save("app.ico", format="ICO", sizes=[(s, s) for s in sizes])
print("ico bytes:", __import__("os").path.getsize("app.ico"))
