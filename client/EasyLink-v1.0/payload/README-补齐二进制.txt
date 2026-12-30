payload 目录说明（补齐二进制）
================================
重打包前，请在这个目录里放齐以下 4 个 Windows 二进制，
版本必须与服务端 easytier-core 一致（本项目用 EasyTier 2.7.0）：

  easytier-core.exe   组网内核
  wintun.dll          虚拟网卡驱动
  Packet.dll          网络抓包库
  WinDivert64.sys     流量接管驱动

然后按 SKILL.md §11 的打包步骤执行：
  python -m PyInstaller EasyLink.spec --noconfirm
  cp dist/EasyLink.exe payload/EasyLink.exe
  python -m PyInstaller EasyLinkSetup.spec --noconfirm

注意：
  · defaults.json 必须保持全空模板，不要预置任何 IP 或地址
  · 客户端里不得出现任何业务服务地址、主密码或管理后台入口
  · 两个 spec 都带 uac_admin=True（创建 TUN 虚拟网卡需要管理员权限）
