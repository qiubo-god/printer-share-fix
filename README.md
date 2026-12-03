<div align="center">

[![build](https://github.com/qiubo-god/printer-share-fix/actions/workflows/build.yml/badge.svg)](https://github.com/qiubo-god/printer-share-fix/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/qiubo-god/printer-share-fix)](https://github.com/qiubo-god/printer-share-fix/releases)
[![license](https://img.shields.io/github/license/qiubo-god/printer-share-fix)](LICENSE)

<img src="docs/icon.png" width="120" alt="Printer Share Fix">

# Printer Share Fix · 打印机共享一键修复

**Windows 局域网打印机共享的“一键修复 / 一键回滚”工具**

单文件 EXE · 零运行时依赖 · XP SP3 → Windows 11 26H2 · 32/64 位通用

**[⬇ 下载最新版](https://github.com/qiubo-god/printer-share-fix/releases/latest)** （约 1 MB，免安装）

<img src="docs/screenshot.png" width="820" alt="界面">

</div>

---

## 这是什么

局域网里“共享打印机连不上”几乎从不是单一原因，而是十来个开关同时不对：服务没起、来宾认证被禁、
打印后台的 RPC 加密等级变了、防火墙挡了 445、SMB1 被卸了、Win10 的 `RpcAuthnLevelPrivacyEnabled`
和 24H2 的 `WindowsProtectedPrintMode` 又各拦一道。

这个工具把上述检查项一次跑完、一次改完，改之前先存快照，**想撤回就点回滚**。

它不猜、不扫、不动你的打印机：**默认不共享任何打印机、不扫描网段、不自动连接别人的共享**。
只把“能不能共享”的底层条件修好，剩下勾不勾共享由你自己决定。

## 界面五个按钮

| 按钮 | 作用 |
|---|---|
| **一键修复（含校验）** | 服务 → 注册表策略 → 防火墙 → SMB1 → 只读检查打印机 → 自动校验，约 1 分钟 |
| **回滚** | 按 `snapshot.dat` 还原注册表 / 服务 / 防火墙 / 共享权限 / 目录权限，打印机一台不动 |
| **放行统信 / Linux** | 让 UOS、麒麟、Ubuntu 免密访问本机共享（详见下一节） |
| 只看诊断 | 纯只读，看看现在哪儿不对 |
| 打开日志 | 实时日志，可上下翻页、可复制 |

参与的每台电脑都跑一遍，**不分主机端 / 客户端**。

## 适用系统

Windows XP SP3 / Vista / 7 / 8 / 8.1 / 10 / 11（含 26H2），32 位与 64 位均可。
原生 Win32 API，不使用 .NET、不使用 Python、不释放任何第三方文件，**一个 exe 拷走就能跑**。

早期系统上会自动降级：XP 只有域/标准两档防火墙，Win7 天生启用 SMB1 则跳过 DISM。

## 修复清单

```text
[服务]  LanmanServer / LanmanWorkstation / Spooler / RpcSs / PlugPlay / Dnscache / lmhosts
[认证]  LimitBlankPasswordUse / RestrictAnonymous / RestrictAnonymousSAM /
        everyoneincludesanonymous / forceguest / LmCompatibilityLevel /
        NtlmMinClientSec / NtlmMinServerSec / AllowInsecureGuestAuth（策略位置另写一份）
[共享]  RestrictNullSessAccess / AutoShareWks / SMB 签名关闭 / LocalAccountTokenFilterPolicy
[打印]  RpcAuthnLevelPrivacyEnabled=0（Win10 0x11b 元凶）
        WindowsProtectedPrintMode=0（24H2 起的新拦截）
        PointAndPrint 三项策略
[防火墙] 域 / 专用 / 公用 三档（XP 为域 / 标准两档）
[SMB1]  Vista/Win7 已启用则跳过；Win8 之后用 DISM 启用 SMB1Protocol
[Linux放行] Guest 启用 / SeDenyNetworkLogonRight 移除 / 共享 Everyone(GA) /
          目录 NTFS Everyone(读写执行删，含继承) / 445 与 LanmanServer 检查
[校验]  服务状态 / 445 监听 / 本机真实打印机数量 / 已连接共享打印机数量
```

其中 `AllowInsecureGuestAuth` 是专治 **“组织的安全策略不允许未经身份验证的来宾访问”** 那条——
Win10 1709 之后客户端默认禁止匿名来宾，主机没设密码时就会反复弹框要账号。两处注册表都写。

## 使用

1. 拷到目标机，双击，UAC 点“是”（需要管理员权限）。
2. 点 **一键修复（含校验）**。
3. 要共享的打印机，在 `控制面板 → 设备与打印机 → 右键 → 打印机属性 → 共享` 勾上，起个短名。
4. 别的机器连 `\\主机名\共享名`，不通就换 `\\IP\共享名`。
5. 有统信 / 麒麟电脑要连本机，再点一次 **放行统信 / Linux**。
6. 想撤销，点 **回滚**（依赖 exe 同目录的 `snapshot.dat`，别删、别跨机器拷）。

### 命令行

```bash
PrinterShareFix.exe -mode fix        # 一键修复
PrinterShareFix.exe -mode lx         # 放行统信 / Linux
PrinterShareFix.exe -mode rollback   # 回滚
PrinterShareFix.exe -mode diagnose   # 只看诊断（只读）
PrinterShareFix.exe -mode verify     # 只校验
```

加 `-quiet` 不弹结束提示。日志写在 exe 同目录 `log\exe_<时间戳>.log`（UTF-8）。

## 让统信 / 麒麟（Linux）免密访问

Linux 的 gvfs / smbclient 连 Windows 共享时走的是匿名（guest）身份。Windows 主机侧默认把这条路堵死，
于是客户端一直弹“需要用户名和密码”，而主机根本没设过密码。**放行统信 / Linux** 做四件事：

1. 启用内置 `Guest` 账户；
2. 把 `Guest` 从「拒绝从网络访问这台计算机」名单里摘掉（`SeDenyNetworkLogonRight`，弹框的头号原因）；
3. 用户自建的每个磁盘共享，共享权限加 `Everyone`（读写），在原有 ACE 基础上追加，不降权；
4. 共享对应的本地目录，NTFS 权限加 `Everyone`（读 / 写 / 执行 / 删除，含继承）。

客户端这样连：

```text
文件夹：文件管理器地址栏  smb://主机IP/共享名     弹框时用户名 guest、密码留空
打印机：打印管理里添加     smb://主机IP/打印机共享名
验证：  smbclient -L //主机IP -N        能列出共享名即通
        smbclient //主机IP/共享名 -N     能 ls 即读权限也通
```

实测（Win10 22H2，放行前 `net use` 报 1385「未授予请求登录类型」）：放行后 `SeDenyNetworkLogonRight` 清空，
无凭据映射 `\\127.0.0.1\共享名` 成功并列出全部文件；回滚后该策略恢复为 `Guest`，共享与目录权限一并还原。

实现上有两个坑值得记一笔：`NetShareSetInfo` 只接受**自相对**格式的安全描述符，直接改原 SD 的 DACL 指针必被拒，
本工具的做法是「原 SD 转 SDDL → 只替换 DACL 段 → 再转回自相对」；判断 `Guest` 是否在拒绝名单时，
LSA 枚举返回异常必须当成“读不到”，早期版本误当成“不在名单”，会静默跳过真正的修复。

## 从源码编译

Linux 上交叉编译（mingw-w64 i686，GCC 10-win32），产物就是那个单文件 exe：

```bash
sudo apt install g++-mingw-w64-i686-win32 mingw-w64-tools
bash scripts/build.sh          # 输出 build/PrinterShareFix.exe
```

`scripts/build.sh` 里是完整的 `-static -static-libgcc -static-libstdc++ -mwindows`
和 `--major-subsystem-version=5`（保证 XP 能加载）。

想换图标：改 `src/make_icon.py`（Pillow 生成 8 个尺寸的 ico）后重跑，再重新 `windres` 即可。

## 风险与免责（请务必读）

这个工具的定位是 **受控内网里的暴力修复**，它明确会做下面这些事：

- **关闭防火墙的域 / 专用 / 公用三档**。如果机器直接暴露在公网或不可信网络，请勿使用，或改用只放开 445 端口的做法。
- **关闭 SMB 签名、放宽 NTLM 等级**。这会降低对中间人攻击的抵抗力。
- **允许未经身份验证的来宾访问**（`AllowInsecureGuestAuth=1`），即允许匿名连共享。
- 点 **放行统信 / Linux** 时会启用 `Guest` 并给共享加 `Everyone` 全权限，
  等于**允许局域网内任意设备匿名读写共享**。只在有物理防火墙或可信内网里用，用完可点 **回滚** 收回。

如果你的环境有物理防火墙、或者本来就是隔离的内网，这套取舍是划算的；
如果机器要连公网，**不要用**，请自己按清单挑着改。

作者不对数据丢失、共享暴露、合规问题负责。用前先在非关键机器上点一次“只看诊断”，
看清楚它要改什么，再决定要不要按“一键修复”。

## 为什么不做成“100% 成功”

共享失败的原因里有一部分不在本机：交换机 ACL、域策略下发、第三方安全软件、打印机驱动缺失。
本工具保证的是“本机侧该开的全开、该关的全关”，剩下的得看日志定位。

## 已知限制

- 客户端首次连共享若提示缺驱动，是服务端 `print$` 没有对应驱动：服务端装一次同型号驱动，或客户端手动指定。
- 某些云桌面 / 受管办公机在系统层面禁用了打印机共享（新建打印机也照样拒绝访问），这不是本工具能解的。
- 回滚不还原 SMB1 组件的安装状态。

## License

MIT
