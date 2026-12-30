# -*- coding: utf-8 -*-
"""生成易联客户端图标文件。

用法：python make_icon.py
产出：payload/easylink.ico（多尺寸 exe / 窗口图标）
      F:/skill/易联客户端图标预览.png（给用户看的放大预览，可选）
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from icons import make_image, save_ico

PAY = os.path.join(HERE, "payload")
os.makedirs(PAY, exist_ok=True)

ico = os.path.join(PAY, "easylink.ico")
save_ico(ico)
print("ICO:", ico, os.path.getsize(ico), "bytes")

preview = "F:/skill/易联客户端图标预览.png"
if os.path.isdir(os.path.dirname(preview)):
    make_image(256).save(preview)
    print("PREVIEW:", preview)
