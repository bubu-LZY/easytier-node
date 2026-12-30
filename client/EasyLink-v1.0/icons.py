# -*- coding: utf-8 -*-
"""易联客户端图标：三个互联节点。

程序 exe / 窗口图标与系统托盘状态图标共用这一套绘制代码，
托盘只是换底色：灰=未连接，黄=连接中/等待批准，绿=已连接，红=异常。
"""
from PIL import Image, ImageDraw

BRAND = (31, 111, 235)          # 品牌蓝
WHITE = (255, 255, 255)

STATE_COLORS = {
    "idle": (110, 118, 129),    # 未连接 · 灰
    "busy": (210, 153, 34),     # 连接中 / 等待批准 · 黄
    "ok": (63, 185, 80),        # 已连接 · 绿
    "error": (248, 81, 73),     # 失败 / 内核退出 · 红
}


def make_image(size=64, bg=BRAND, fg=WHITE, scale=4):
    """超采样绘制后缩小，保证 16x16 托盘尺寸下仍然清晰。"""
    s = size * scale
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, s - 1, s - 1), radius=int(s * 0.22),
                        fill=bg + (255,))
    pts = [(0.28, 0.30), (0.72, 0.30), (0.50, 0.72)]
    at = lambda p: (int(p[0] * s), int(p[1] * s))
    d.line([at(p) for p in pts] + [at(pts[0])], fill=fg + (255,),
           width=max(2, int(s * 0.055)), joint="curve")
    r = int(s * 0.095)
    for p in pts:
        x, y = at(p)
        d.ellipse((x - r, y - r, x + r, y + r), fill=fg + (255,))
        r2 = int(r * 0.48)
        d.ellipse((x - r2, y - r2, x + r2, y + r2), fill=bg + (255,))
    return im.resize((size, size), Image.LANCZOS)


def state_image(state, size=64):
    return make_image(size, STATE_COLORS.get(state, BRAND))


def save_ico(path):
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48),
             (64, 64), (128, 128), (256, 256)]
    make_image(256).save(path, format="ICO", sizes=sizes)
