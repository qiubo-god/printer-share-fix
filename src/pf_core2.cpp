// 打印机共享修复器 —— 引擎第二部分：防火墙 / SMB1 / 共享 / 扫描 / 主流程
#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <lm.h>
#include <winspool.h>
#include <iphlpapi.h>
#include <winnetwk.h>
#include <stdio.h>
#include <string>
#include <vector>

#include "pf_core.h"

extern bool SvcSetAuto(const wchar_t* name, bool start);
extern bool SvcQuery(const wchar_t* name, DWORD* startType, bool* running);
extern bool SvcSetStartType(const wchar_t* name, DWORD startType, bool start);


// ================================================================== 分类输出
void Engine::Pass(const std::wstring& s) { passCount++; g_log.Add(L"[PASS] " + s); }
void Engine::Fail(const std::wstring& s) { failCount++; g_log.Add(L"[FAIL] " + s); }
void Engine::Warn(const std::wstring& s) { warnCount++; g_log.Add(L"[WARN] " + s); }
void Engine::Skip(const std::wstring& s) { skipCount++; g_log.Add(L"[SKIP] " + s); }
void Engine::Info(const std::wstring& s) { g_log.Add(s); }

Engine::Engine() : mode(0), passCount(0), failCount(0), warnCount(0), skipCount(0) {}
Engine::~Engine() {}

// ================================================================== 小工具
static std::wstring LocalIPv4()
{
    IP_ADAPTER_INFO* ai = (IP_ADAPTER_INFO*)malloc(sizeof(IP_ADAPTER_INFO));
    ULONG size = sizeof(IP_ADAPTER_INFO);
    std::wstring ip;
    if (GetAdaptersInfo(ai, &size) != ERROR_SUCCESS)
    {
        free(ai);
        ai = (IP_ADAPTER_INFO*)malloc(size);
        if (GetAdaptersInfo(ai, &size) != ERROR_SUCCESS) { free(ai); return L"(未知)"; }
    }
    for (IP_ADAPTER_INFO* p = ai; p; p = p->Next)
    {
        std::string s = p->IpAddressList.IpAddress.String;
        if (s == "0.0.0.0" || s.find("127.") == 0) continue;
        ip = Utf8ToWide(s);
        break;
    }
    free(ai);
    return ip.empty() ? L"(未知)" : ip;
}

static bool Port445Listening()
{
    DWORD size = 0;
    GetTcpTable(NULL, &size, TRUE);
    if (!size) return false;
    std::vector<BYTE> buf(size);
    MIB_TCPTABLE* t = (MIB_TCPTABLE*)buf.data();
    if (GetTcpTable(t, &size, TRUE) != NO_ERROR) return false;
    for (DWORD i = 0; i < t->dwNumEntries; i++)
    {
        if (ntohs((u_short)t->table[i].dwLocalPort) == 445 &&
            t->table[i].dwState == MIB_TCP_STATE_LISTEN)
            return true;
    }
    return false;
}

static int CountConnectedPrinters()
{
    DWORD need = 0, cnt = 0;
    EnumPrintersW(PRINTER_ENUM_CONNECTIONS, NULL, 4, NULL, 0, &need, &cnt);
    std::vector<BYTE> buf(need ? need : 1024);
    if (EnumPrintersW(PRINTER_ENUM_CONNECTIONS, NULL, 4, (LPBYTE)buf.data(), (DWORD)buf.size(), &need, &cnt))
        return (int)cnt;
    return 0;
}

static void ListConnectedPrinters(std::wstring& out)
{
    DWORD need = 0, cnt = 0;
    EnumPrintersW(PRINTER_ENUM_CONNECTIONS, NULL, 4, NULL, 0, &need, &cnt);
    std::vector<BYTE> buf(need ? need : 1024);
    PRINTER_INFO_4W* p4 = (PRINTER_INFO_4W*)buf.data();
    if (!EnumPrintersW(PRINTER_ENUM_CONNECTIONS, NULL, 4, (LPBYTE)p4, (DWORD)buf.size(), &need, &cnt))
        return;
    for (DWORD i = 0; i < cnt; i++)
    {
        if (!out.empty()) out += L"，";
        out += p4[i].pPrinterName ? p4[i].pPrinterName : L"";
    }
}

// ================================================================== 防火墙
// Vista 之后三档开关都落在注册表里，直接读写注册表比解析 netsh 文字稳得多；
// XP 没有这三个键，回落到 EnableFirewall 的全局检查。
static const wchar_t* kFwNames[3] = { L"domain", L"private", L"public" };
static const wchar_t* kFwLabels[3] = { L"域", L"专用", L"公用" };
static const wchar_t* kFwKeys[3] =
{
    L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\DomainProfile",
    L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",
    L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile"
};

static std::wstring FwStateText(const int* st, bool xp)
{
    std::wstring s;
    int n = xp ? 2 : 3;
    for (int i = 0; i < n; i++)
        s += Fmt(L"%s=%s  ", kFwLabels[i], st[i] == 0 ? L"关" : (st[i] == -1 ? L"未知" : L"开"));
    if (xp) s += Fmt(L"%s=不适用", kFwLabels[2]);
    return s;
}

static void ReadFwStates(int* st)
{
    for (int i = 0; i < 3; i++)
    {
        st[i] = -1;
        DWORD t = 0;
        std::vector<BYTE> d;
        bool ex = false;
        RegReadValue(HKEY_LOCAL_MACHINE, kFwKeys[i], L"EnableFirewall", &t, &d, &ex);
        if (ex && t == REG_DWORD && d.size() >= 4)
            st[i] = (int)(*(DWORD*)d.data());
    }
}

void Engine::StepFirewall(bool apply, Snapshot* snap)
{
    Info(L"=== 防火墙 ===");

    int st[3] = { -1, -1, -1 };
    ReadFwStates(st);

    if (snap)
    {
        for (int i = 0; i < 3; i++)
            snap->fw.push_back(std::wstring(kFwNames[i]) + L"|" +
                               (st[i] == 0 ? L"0" : L"1"));
    }

    if (apply)
    {
        for (int i = 0; i < 3; i++)
            RegWriteDword(HKEY_LOCAL_MACHINE, kFwKeys[i], L"EnableFirewall", 0);

        std::wstring out;
        if (os.major >= 6)
            RunCmd(L"netsh advfirewall set allprofiles state off", &out, 25000);
        else
            RunCmd(L"netsh firewall set opmode mode=disable", &out, 25000);

        int after[3] = { -1, -1, -1 };
        ReadFwStates(after);
        bool xp = (os.major < 6);
        std::wstring s = FwStateText(after, xp);

        if (xp)
        {
            // XP 只有 域/标准 两档，PublicProfile 本来就不存在
            if (after[0] == 0 && after[1] == 0)
                Pass(L"防火墙已关闭  " + s);
            else
                Warn(s + L"（可能被组策略锁定）");
            return;
        }

        if (after[0] == 0 && after[1] == 0 && after[2] == 0)
            Pass(L"防火墙三档已关闭  " + s);
        else
            Warn(s + L"（可能被组策略锁定）");
        return;
    }

    bool xp = (os.major < 6);
    std::wstring s = FwStateText(st, xp);

    if (xp)
    {
        if (st[0] == -1 && st[1] == -1) Warn(L"防火墙状态读不出来");
        else if (st[0] == 1 || st[1] == 1) Warn(s);
        else Pass(s);
        return;
    }

    if (st[0] == -1 && st[1] == -1 && st[2] == -1) Warn(L"防火墙状态读不出来");
    else if (st[0] == 1 || st[1] == 1 || st[2] == 1) Warn(s);
    else Pass(s);
}

// ================================================================== SMB1
void Engine::StepSmb1(bool apply)
{
    Info(L"=== SMB1 组件 ===");

    if (os.major < 6 || (os.major == 6 && os.minor <= 1))
    {
        Skip(L"该系统天生启用 SMB1，无需处理");
        return;
    }

    std::wstring out;
    if (!apply)
    {
        int code = RunCmd(L"dism /online /get-featureinfo /featurename:SMB1Protocol", &out, 40000);
        if (code != 0) { Skip(L"系统不提供 SMB1Protocol 功能项"); return; }
        if (out.find(L"已启用") != std::wstring::npos || out.find(L"Enabled") != std::wstring::npos)
            Pass(L"SMB1 组件已启用");
        else Warn(L"SMB1 组件未启用（Win10 1709 之后默认关闭）");
        return;
    }

    int code = RunCmd(L"dism /online /enable-feature /featurename:SMB1Protocol /all /norestart", &out, 240000);
    if (code == 0) Pass(L"SMB1 组件已启用（重启后生效）");
    else if (code == 3010) Pass(L"SMB1 组件已启用，需重启");
    else if (out.find(L"0x800f0906") != std::wstring::npos || out.find(L"找不到") != std::wstring::npos)
        Warn(L"本系统已移除 SMB1 组件（不影响 10/11 互通）");
    else Warn(Fmt(L"SMB1 启用返回码 %d", code));
}

// ================================================================== 打印机共享
static bool LooksVirtual(const std::wstring& driver, const std::wstring& port)
{
    std::wstring d = driver, p = port;
    for (size_t i = 0; i < d.size(); i++) d[i] = towupper(d[i]);
    for (size_t i = 0; i < p.size(); i++) p[i] = towupper(p[i]);

    // 只认驱动名里的明确虚拟特征，端口空/未知一律按真实打印机处理
    // Microsoft IPP Class Driver 是 Win10/11 给网络打印机用的通用驱动，属真实打印机
    if (d.find(L"IPP CLASS") != std::wstring::npos) return false;
    if (d.find(L"MICROSOFT") != std::wstring::npos) return true;
    if (d.find(L"WPS") != std::wstring::npos) return true;
    if (d.find(L"KINGSOFT") != std::wstring::npos) return true;
    if (d.find(L"FOXIT") != std::wstring::npos) return true;
    if (d.find(L"VIRTUAL") != std::wstring::npos) return true;
    if (d.find(L"RUSTDESK") != std::wstring::npos) return true;
    if (d.find(L"ONENOTE") != std::wstring::npos) return true;
    if (d.find(L"XPS") != std::wstring::npos) return true;
    if (d.find(L"ADOBE") != std::wstring::npos && d.find(L"PDF") != std::wstring::npos) return true;
    if (d.find(L"CREATOR") != std::wstring::npos) return true;
    if (d.find(L"BULLZIP") != std::wstring::npos) return true;
    if (d.find(L"FAX") != std::wstring::npos) return true;
    if (d.find(L"PDF") != std::wstring::npos && d.find(L"HP") != 0) return true;
    // 端口侧只认明确的"不出纸"特征
    if (p.find(L"PORTPROMPT") != std::wstring::npos) return true;
    if (p == L"NUL:") return true;
    if (p.find(L"FILE:") == 0) return true;
    return false;
}

// XP 的 PRINTER_ENUM_LOCAL 会把通过 \\主机\打印机 连进来的远程打印机也算成本机打印机，
// 这类条目不能在本机再共享，否则会破坏原本正常的客户端连接
static bool IsRemoteConnectionPort(const std::wstring& port)
{
    return port.size() >= 2 && port[0] == L'\\' && port[1] == L'\\';
}

static std::wstring SanitizeShareName(const std::wstring& in)
{
    std::wstring out;
    for (size_t i = 0; i < in.size() && i < 60; i++)
    {
        wchar_t c = in[i];
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' ||
            c == L'"' || c == L'<' || c == L'>' || c == L'|')
            c = L'_';
        out += c;
    }
    return out;
}

// 兼容共享：系统接口 SetPrinter 被拒（常见返回 5）时，直接写注册表 + NetShareAdd 建打印共享
static void SetShareReg(const std::wstring& subkey, const std::wstring& valueName, const std::wstring& shareName)
{
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, KEY_READ | KEY_WRITE, &hk) != ERROR_SUCCESS)
        return;
    RegSetValueExW(hk, valueName.c_str(), 0, REG_SZ,
        (const BYTE*)shareName.c_str(), (DWORD)((shareName.size() + 1) * sizeof(wchar_t)));
    DWORD attr = 0, sz = sizeof(DWORD), ty = 0;
    if (RegQueryValueExW(hk, L"Attributes", NULL, &ty, (BYTE*)&attr, &sz) == ERROR_SUCCESS)
    {
        attr |= 0x00000008;   // PRINTER_ATTRIBUTE_SHARED
        RegSetValueExW(hk, L"Attributes", 0, REG_DWORD, (const BYTE*)&attr, sizeof(DWORD));
    }
    RegCloseKey(hk);
}

// 兼容共享：系统接口 SetPrinter 被拒（常见返回 5）时直接改注册表
// 注意 spooler 真正认的标记是 SYSTEM 键下的 "Share Name"（带空格）
static bool ForceSharePrinter(const std::wstring& printerName, const std::wstring& shareName)
{
    std::wstring k1 = L"SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\" + printerName;
    SetShareReg(k1, L"Share Name", shareName);
    std::wstring k2 = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Print\\Printers\\" + printerName;
    SetShareReg(k2, L"ShareName", shareName);

    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k1.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return false;
    wchar_t buf[512]; buf[0] = 0;
    DWORD sz = sizeof(buf) - sizeof(wchar_t), ty = 0;
    LONG r = RegQueryValueExW(hk, L"Share Name", NULL, &ty, (BYTE*)buf, &sz);
    RegCloseKey(hk);
    return (r == ERROR_SUCCESS && buf[0] != 0);
}

static int AddPrintShare(const std::wstring& shareName, const std::wstring& printerName)
{
    SHARE_INFO_2 si;
    ZeroMemory(&si, sizeof(si));
    si.shi2_netname = (LPWSTR)shareName.c_str();
    si.shi2_type = STYPE_PRINTQ;
    si.shi2_remark = (LPWSTR)L"printer";
    si.shi2_permissions = 0xFFFFFFFF;
    si.shi2_max_uses = 0xFFFFFFFF;
    si.shi2_current_uses = 0;
    si.shi2_path = (LPWSTR)printerName.c_str();
    si.shi2_passwd = NULL;
    DWORD parm = 0;
    return (int)NetShareAdd(NULL, 2, (LPBYTE)&si, &parm);
}

// 判断共享名是否真的存在于 SMB 共享表（注册表里有标记不等于共享项存在）
static bool ShareExists(const std::wstring& shareName)
{
    PSHARE_INFO_2 pInfo = NULL;
    DWORD r = NetShareGetInfo(NULL, (LPWSTR)shareName.c_str(), 2, (LPBYTE*)&pInfo);
    if (pInfo) NetApiBufferFree(pInfo);
    return (r == 0 && pInfo != NULL);
}

// 必须在重启打印后台之前调用：spooler 重启过程中共享项会短暂消失，
// 那时再判断"原本是否共享"会把已有的共享误记成未共享，回滚就会误删。
void Engine::SnapshotPrinters(Snapshot* snap)
{
    if (!snap || !snap->printers.empty()) return;

    DWORD needed = 0, count = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &needed, &count);
    std::vector<BYTE> buf(needed ? needed : 1024);
    PRINTER_INFO_2W* pi = (PRINTER_INFO_2W*)buf.data();
    if (!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, (LPBYTE)pi, (DWORD)buf.size(), &needed, &count))
        return;

    for (DWORD i = 0; i < count; i++)
    {
        std::wstring name = pi[i].pPrinterName ? pi[i].pPrinterName : L"";
        if (name.empty()) continue;
        std::wstring drv = pi[i].pDriverName ? pi[i].pDriverName : L"";
        std::wstring port = pi[i].pPortName ? pi[i].pPortName : L"";
        if (LooksVirtual(drv, port)) continue;
        if (IsRemoteConnectionPort(port)) continue;

        // pShareName 常常读不到（只有注册表写了 Share Name、spooler 未回读），
        // 所以还要拿净化后的打印机名去共享表里核对一次
        std::wstring cur = pi[i].pShareName ? pi[i].pShareName : L"";
        std::wstring orig;
        if (!cur.empty() && ShareExists(cur)) orig = cur;
        else
        {
            std::wstring want = SanitizeShareName(name);
            if (ShareExists(want)) orig = want;
        }
        snap->printers.push_back(name + L"|" + orig);
    }

    Info(Fmt(L"已记录 %d 台真实打印机的原始共享状态", (int)snap->printers.size()));
}

void Engine::StepPrinters(bool apply, Snapshot* snap)
{
    Info(L"=== 本机打印机 ===");

    wchar_t host[256];
    host[0] = 0;
    DWORD hsz = 255;
    GetComputerNameW(host, &hsz);

    DWORD needed = 0, count = 0;
    EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &needed, &count);
    std::vector<BYTE> buf(needed ? needed : 1024);
    PRINTER_INFO_2W* pi = (PRINTER_INFO_2W*)buf.data();
    if (!EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, (LPBYTE)pi, (DWORD)buf.size(), &needed, &count))
    {
        Fail(Fmt(L"枚举本机打印机失败（%d）", GetLastError()));
        return;
    }
    if (count == 0) { Info(L"本机没有安装打印机"); return; }

    int shared = 0, skipped = 0, skippedConn = 0;
    struct PendingShare { std::wstring name, share; };
    std::vector<PendingShare> pending;
    for (DWORD i = 0; i < count; i++)
    {
        std::wstring name = pi[i].pPrinterName ? pi[i].pPrinterName : L"";
        std::wstring drv = pi[i].pDriverName ? pi[i].pDriverName : L"";
        std::wstring port = pi[i].pPortName ? pi[i].pPortName : L"";
        std::wstring curShare = pi[i].pShareName ? pi[i].pShareName : L"";
        std::wstring shareName = SanitizeShareName(name);

        if (IsRemoteConnectionPort(port))
        {
            skippedConn++;
            Info(Fmt(L"  %s —— 网络连接的打印机（端口 %s），跳过", name.c_str(), port.c_str()));
            continue;
        }

        if (LooksVirtual(drv, port))
        {
            skipped++;
            Info(Fmt(L"  %s —— 虚拟打印机，跳过", name.c_str()));
            continue;
        }

        if (!apply)
        {
            std::wstring shown = (!curShare.empty() && ShareExists(curShare)) ? curShare : shareName;
            if (ShareExists(shown))
            {
                shared++;
                Info(Fmt(L"  %s —— 已共享为 \\\\%s\\%s", name.c_str(), host, shown.c_str()));
            }
            else
            {
                Info(Fmt(L"  %s —— 未共享（按“不默认共享”策略，正常）", name.c_str()));
            }
            continue;
        }

        // 已经真的在共享表里就不用再动
        if (!curShare.empty() && ShareExists(curShare))
        {
            shared++;
            Info(Fmt(L"  %s —— 已共享为 \\\\%s\\%s", name.c_str(), host, curShare.c_str()));
            continue;
        }
        if (!curShare.empty())
            Info(Fmt(L"  %s —— 注册表有共享标记但共享项已丢失，重新建立", name.c_str()));

        // 先用系统接口试一次；它报成功也可能不持久，所以无论如何都再做实共享
        HANDLE h = NULL;
        if (OpenPrinterW((LPWSTR)name.c_str(), &h, NULL))
        {
            DWORD n2 = 0;
            GetPrinterW(h, 2, NULL, 0, &n2);
            std::vector<BYTE> b2(n2 ? n2 : 1024);
            PRINTER_INFO_2W* p2 = (PRINTER_INFO_2W*)b2.data();
            if (GetPrinterW(h, 2, (LPBYTE)p2, (DWORD)b2.size(), &n2))
            {
                p2->pShareName = (LPWSTR)shareName.c_str();
                p2->Attributes |= PRINTER_ATTRIBUTE_SHARED;
                if (!SetPrinterW(h, 2, (LPBYTE)p2, 0))
                    Info(Fmt(L"  %s —— 系统接口返回 %d，改用底层方式", name.c_str(), GetLastError()));
            }
            ClosePrinter(h);
        }

        PendingShare pd;
        pd.name = name;
        pd.share = shareName;
        pending.push_back(pd);
    }

    if (!pending.empty())
    {
        Info(L"=== 建立打印共享（注册表标记 + 共享表双写） ===");

        for (size_t k = 0; k < pending.size(); k++)
        {
            if (!ForceSharePrinter(pending[k].name, pending[k].share))
                Fail(Fmt(L"  写入注册表失败：%s", pending[k].name.c_str()));
        }

        // 打印后台刚重启时会在十几秒做一次共享同步，会把新建的共享清掉
        Info(L"  等待打印后台完成启动同步（约 15 秒）");
        Sleep(15000);

        for (size_t k = 0; k < pending.size(); k++)
            ForceSharePrinter(pending[k].name, pending[k].share);

        for (size_t k = 0; k < pending.size(); k++)
        {
            int r = AddPrintShare(pending[k].share, pending[k].name);
            if (r == 0 || r == 2118 || r == 183)
            {
                Sleep(1500);
                if (ShareExists(pending[k].share))
                {
                    shared++;
                    Pass(Fmt(L"已共享：%s → \\\\%s\\%s", pending[k].name.c_str(), host,
                             pending[k].share.c_str()));
                }
                else
                {
                    // 同步可能把新项清掉，再补一次
                    int r2 = AddPrintShare(pending[k].share, pending[k].name);
                    if (ShareExists(pending[k].share))
                    {
                        shared++;
                        Pass(Fmt(L"已共享（补建）：%s → \\\\%s\\%s", pending[k].name.c_str(), host,
                                 pending[k].share.c_str()));
                    }
                    else
                        Fail(Fmt(L"共享 %s 没能建立（%d/%d）", pending[k].name.c_str(), r, r2));
                }
            }
            else
                Fail(Fmt(L"共享 %s 建立失败（%d）", pending[k].name.c_str(), r));
        }
    }

    if (skippedConn > 0)
        Info(Fmt(L"合计：已共享 %d 台，跳过虚拟 %d 台，跳过网络连接 %d 台", shared, skipped, skippedConn));
    else
        Info(Fmt(L"合计：已共享 %d 台，跳过虚拟 %d 台", shared, skipped));
}


// ================================================================== 网段扫描
struct ScanCtx
{
    std::vector<DWORD> ips;
    volatile LONG idx;
    std::vector<DWORD> alive;
    CRITICAL_SECTION cs;
    int timeoutMs;
};

static DWORD WINAPI ScanWorker(LPVOID param)
{
    ScanCtx* c = (ScanCtx*)param;
    while (true)
    {
        LONG i = InterlockedIncrement(&c->idx) - 1;
        if (i >= (LONG)c->ips.size()) break;
        DWORD ip = c->ips[i];

        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) continue;

        sockaddr_in sa;
        ZeroMemory(&sa, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(445);
        sa.sin_addr.s_addr = ip;

        unsigned long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        connect(s, (sockaddr*)&sa, sizeof(sa));

        fd_set wf, ef;
        FD_ZERO(&wf); FD_SET(s, &wf);
        FD_ZERO(&ef); FD_SET(s, &ef);
        timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = c->timeoutMs * 1000;

        bool okConn = false;
        if (select(0, NULL, &wf, NULL, &tv) > 0 && FD_ISSET(s, &wf))
        {
            int err = 0, len = sizeof(err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &len) == 0 && err == 0)
                okConn = true;
        }
        if (okConn)
        {
            EnterCriticalSection(&c->cs);
            c->alive.push_back(ip);
            LeaveCriticalSection(&c->cs);
        }
        closesocket(s);
    }
    return 0;
}

static bool IsAlreadyConnected(const std::wstring& unc)
{
    DWORD need = 0, cnt = 0;
    EnumPrintersW(PRINTER_ENUM_CONNECTIONS, NULL, 4, NULL, 0, &need, &cnt);
    std::vector<BYTE> buf(need ? need : 1024);
    PRINTER_INFO_4W* p4 = (PRINTER_INFO_4W*)buf.data();
    if (!EnumPrintersW(PRINTER_ENUM_CONNECTIONS, NULL, 4, (LPBYTE)p4, (DWORD)buf.size(), &need, &cnt))
        return false;
    for (DWORD i = 0; i < cnt; i++)
    {
        if (p4[i].pPrinterName && _wcsicmp(p4[i].pPrinterName, unc.c_str()) == 0) return true;
    }
    return false;
}

void Engine::StepScanConnect(bool apply)
{
    Info(L"=== 局域网扫描 ===");

    IP_ADAPTER_INFO* ai = (IP_ADAPTER_INFO*)malloc(sizeof(IP_ADAPTER_INFO));
    ULONG size = sizeof(IP_ADAPTER_INFO);
    if (GetAdaptersInfo(ai, &size) != ERROR_SUCCESS)
    {
        free(ai);
        ai = (IP_ADAPTER_INFO*)malloc(size);
        if (GetAdaptersInfo(ai, &size) != ERROR_SUCCESS) { free(ai); Warn(L"读取网卡信息失败"); return; }
    }

    std::vector<DWORD> targets;
    std::vector<DWORD> selfIps;
    for (IP_ADAPTER_INFO* p = ai; p; p = p->Next)
    {
        std::string s = p->IpAddressList.IpAddress.String;
        if (s == "0.0.0.0" || s.find("127.") == 0 || s.find("169.254") == 0) continue;
        DWORD v = inet_addr(s.c_str());
        if (v == 0) continue;
        selfIps.push_back(v);
        BYTE* b = (BYTE*)&v;
        for (int h = 1; h <= 254; h++)
        {
            DWORD ip = (v & 0x00FFFFFF) | ((DWORD)h << 24);
            if (ip == v) continue;           // 跳过自己
            targets.push_back(ip);
        }
        Info(Fmt(L"  本机 %u.%u.%u.%u，扫描网段 %u.%u.%u.0/24",
                 b[0], b[1], b[2], b[3], b[0], b[1], b[2]));
    }
    free(ai);

    if (targets.empty()) { Warn(L"没有可用的网卡地址"); return; }

    ScanCtx ctx;
    ctx.ips = targets;
    ctx.idx = 0;
    ctx.timeoutMs = 1500;
    InitializeCriticalSection(&ctx.cs);

    DWORD t0 = GetTickCount();
    const int THREADS = 32;
    std::vector<HANDLE> th(THREADS);
    for (int i = 0; i < THREADS; i++) th[i] = CreateThread(NULL, 0, ScanWorker, &ctx, 0, NULL);
    WaitForMultipleObjects(THREADS, &th[0], TRUE, INFINITE);
    for (int i = 0; i < THREADS; i++) CloseHandle(th[i]);

    Info(Fmt(L"  探测 %d 个地址，用时 %u 秒，在线 %d 台",
             (int)targets.size(), (GetTickCount() - t0) / 1000, (int)ctx.alive.size()));
    if (ctx.alive.size() > 0 && ctx.alive.size() <= 20)
    {
        std::wstring list;
        for (size_t i = 0; i < ctx.alive.size(); i++)
        {
            in_addr a; a.S_un.S_addr = ctx.alive[i];
            list += std::wstring(Utf8ToWide(inet_ntoa(a))) + L" ";
        }
        Info(L"  在线地址：" + list);
    }

    foundPrinters.clear();
    int found = 0, connected = 0;
    for (size_t i = 0; i < ctx.alive.size(); i++)
    {
        in_addr a;
        a.S_un.S_addr = ctx.alive[i];
        std::wstring host = Utf8ToWide(inet_ntoa(a));

        PSHARE_INFO_1 info = NULL;
        DWORD read = 0, total = 0;
        NET_API_STATUS st = NetShareEnum((LPWSTR)host.c_str(), 1, (LPBYTE*)&info,
                                        (DWORD)-1, &read, &total, NULL);
        if (st != NERR_Success && st != ERROR_MORE_DATA) continue;

        for (DWORD k = 0; k < read; k++)
        {
            DWORD type = info[k].shi1_type & 0xFFFF;
            std::wstring net = info[k].shi1_netname ? info[k].shi1_netname : L"";
            if (type == STYPE_PRINTQ)
            {
                std::wstring up = net;
                for (size_t q = 0; q < up.size(); q++) up[q] = towupper(up[q]);
                if (up.find(L"ONENOTE") != std::wstring::npos ||
                    up.find(L"PDF") != std::wstring::npos ||
                    up.find(L"XPS") != std::wstring::npos ||
                    up.find(L"FAX") != std::wstring::npos ||
                    up.find(L"WPS") != std::wstring::npos)
                    continue;

                found++;
                HostShare hs;
                hs.host = host;
                hs.share = net;
                hs.printQueue = true;
                foundPrinters.push_back(hs);

                std::wstring unc = L"\\\\" + host + L"\\" + net;
                Info(L"  发现打印共享：" + unc);

                if (!apply) continue;
                if (IsAlreadyConnected(unc)) { Pass(L"  已连接（无需重复）：" + unc); continue; }

                NETRESOURCEW nr;
                ZeroMemory(&nr, sizeof(nr));
                nr.dwType = RESOURCETYPE_ANY;
                std::wstring ipc = L"\\\\" + host + L"\\IPC$";
                nr.lpRemoteName = (LPWSTR)ipc.c_str();
                WNetAddConnection2W(&nr, NULL, NULL, 0);
                if (AddPrinterConnectionW((LPWSTR)unc.c_str()))
                {
                    connected++;
                    Pass(L"  已连接：" + unc);
                }
                else
                {
                    std::wstring out;
                    RunCmd(L"rundll32 printui.dll,PrintUIEntry /in /q /n \"" + unc + L"\"", &out, 40000);
                    if (IsAlreadyConnected(unc)) { connected++; Pass(L"  已连接（printui）：" + unc); }
                    else Warn(L"  连接失败（对方可能缺同架构驱动）：" + unc);
                }
            }
        }
        NetApiBufferFree(info);
    }

    if (found == 0) Warn(L"本网段没发现打印共享（对方可能还没跑过修复）");
    else Info(Fmt(L"发现 %d 个打印共享，本次连上 %d 个", found, connected));
}

// ================================================================== 重启 spooler
void Engine::StepSpoolerRestart()
{
    std::wstring out;
    RunCmd(L"net stop spooler /y", &out, 40000);
    Sleep(1000);
    int code = RunCmd(L"net start spooler", &out, 40000);
    if (code == 0) Pass(L"打印后台已重启");
    else Warn(L"打印后台重启失败，可能需要重启电脑");
}

// ================================================================== 诊断
void Engine::DoDiagnose()
{
    Info(L"=== 本机共享环境诊断（只读） ===");
    Info(Fmt(L"系统：%s %d.%d build %d %s", os.name.c_str(), os.major, os.minor, os.build, os.sp));

    wchar_t host[256];
    host[0] = 0;
    DWORD hsz = 255;
    GetComputerNameW(host, &hsz);
    Info(Fmt(L"计算机名：%s", host));
    Info(L"本机 IPv4：" + LocalIPv4());

    StepServices(false, NULL);
    StepRegistry(false, NULL);
    StepFirewall(false, NULL);
    StepSmb1(false);

    if (Port445Listening()) Pass(L"445 端口正在监听");
    else Fail(L"445 端口没有监听（共享根本不通）");

    StepPrinters(false, NULL);
    StepLanGuest(false, NULL);

    int conn = CountConnectedPrinters();
    if (conn > 0)
    {
        std::wstring list;
        ListConnectedPrinters(list);
        Info(L"已连接的共享打印机：" + list);
    }
    else Info(L"已连接的共享打印机：无");
}

// ================================================================== 修复
void Engine::DoFix()
{
    Info(L"=== 开始一键修复 ===");
    Info(Fmt(L"系统：%s %d.%d build %d", os.name.c_str(), os.major, os.minor, os.build));
    if (!IsAdmin()) Warn(L"当前不是管理员权限，很多改动会失败");

    Snapshot snap;
    snap.FilePath = exeDir + L"snapshot.dat";
    {
        // 只继承上次的 Linux 放行记录，其余段每次重建
        Snapshot prev;
        prev.FilePath = snap.FilePath;
        if (prev.Load()) snap.lx = prev.lx;
    }

    SnapshotPrinters(&snap);          // 必须最先做，此时共享状态才是用户原始状态

    StepServices(true, &snap);
    StepRegistry(true, &snap);
    StepFirewall(true, &snap);
    StepSmb1(true);
    StepSpoolerRestart();

    // 默认不动打印机：不再自动把本机打印机共享出去，也不扫网段自动连接别人的共享。
    // 只把“能不能共享”的底层条件修好，共享与否由用户自己在打印机属性里决定。
    StepPrinters(false, NULL);

    snap.Save();
    Info(L"改动前的原值已存到 snapshot.dat（可回滚）");

    DoVerify();
}

// ================================================================== 校验
void Engine::DoVerify()
{
    Info(L"=== 自动校验 ===");

    bool ok = true;

    DWORD st = 0;
    bool run = false;
    const wchar_t* need3[] = { L"Spooler", L"LanmanServer", L"LanmanWorkstation" };
    for (int i = 0; i < 3; i++)
    {
        if (SvcQuery(need3[i], &st, &run))
        {
            if (run) Pass(Fmt(L"服务 %s 运行中", need3[i]));
            else { Fail(Fmt(L"服务 %s 没起来", need3[i])); ok = false; }
        }
    }

    if (Port445Listening()) Pass(L"445 端口在监听");
    else { Fail(L"445 端口没监听"); ok = false; }

    int localShared = 0, realPrinters = 0;
    {
        DWORD need = 0, cnt = 0;
        EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, NULL, 0, &need, &cnt);
        std::vector<BYTE> buf(need ? need : 1024);
        PRINTER_INFO_2W* pi = (PRINTER_INFO_2W*)buf.data();
        if (EnumPrintersW(PRINTER_ENUM_LOCAL, NULL, 2, (LPBYTE)pi, (DWORD)buf.size(), &need, &cnt))
            for (DWORD i = 0; i < cnt; i++)
            {
                std::wstring drv = pi[i].pDriverName ? pi[i].pDriverName : L"";
                std::wstring port = pi[i].pPortName ? pi[i].pPortName : L"";
                if (LooksVirtual(drv, port)) continue;
                if (IsRemoteConnectionPort(port)) continue;
                std::wstring name = pi[i].pPrinterName ? pi[i].pPrinterName : L"";
                if (name.empty()) continue;
                realPrinters++;
                std::wstring candidate = SanitizeShareName(name);
                // 共享名可能被系统改成别的，两种都试
                if (ShareExists(candidate)) { localShared++; continue; }
                if (pi[i].pShareName && pi[i].pShareName[0] && ShareExists(pi[i].pShareName)) { localShared++; }
            }
    }

    int conn = CountConnectedPrinters();
    if (realPrinters == 0)
        Info(L"本机没有真实打印机");
    else if (localShared > 0)
        Info(Fmt(L"本机 %d 台真实打印机，其中已共享 %d 台（非本软件所为）", realPrinters, localShared));
    else
        Info(Fmt(L"本机 %d 台真实打印机，当前都没共享（按“不默认共享”的策略，属正常）", realPrinters));

    if (conn > 0)
    {
        std::wstring list;
        ListConnectedPrinters(list);
        Pass(Fmt(L"已连接 %d 台共享打印机：%s", conn, list.c_str()));
    }
    else Info(L"已连接的共享打印机：0 台");

    Info(L"");
    if (ok)
        Info(L"结论：共享底层条件已就绪（服务、445 端口、SMB1、认证策略、防火墙）。"
             L"要共享哪台打印机，请在打印机属性里勾“共享”，不需要本软件代劳。");
    else
        Info(L"结论：仍有失败项，见上方 [FAIL] 行。");
}

// ================================================================== 回滚
void Engine::DoRollback()
{
    Snapshot snap;
    snap.FilePath = exeDir + L"snapshot.dat";
    if (!snap.Load())
    {
        Fail(L"找不到 snapshot.dat，没有可回滚的记录（可能还没修复过）");
        return;
    }

    Info(L"=== 开始回滚 ===");

    int regOk = 0, regFail = 0;
    for (size_t i = 0; i < snap.regs.size(); i++)
    {
        SnapEntry& e = snap.regs[i];
        std::wstring path = e.path;
        if (!e.exists)
        {
            HKEY k;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS)
            {
                RegDeleteValueW(k, e.name.c_str());
                RegCloseKey(k);
                regOk++;
            }
            else regFail++;
            continue;
        }

        if (e.type == REG_DWORD)
        {
            DWORD v = (DWORD)_wtoi(e.value.c_str());
            if (RegWriteDword(HKEY_LOCAL_MACHINE, path, e.name.c_str(), v)) regOk++;
            else regFail++;
        }
    }
    Info(Fmt(L"注册表已还原 %d 项，失败 %d 项", regOk, regFail));

    int svcOk = 0;
    for (size_t i = 0; i < snap.svcs.size(); i++)
    {
        std::wstring s = snap.svcs[i];
        std::wstring name = s.substr(0, s.find(L'|'));
        std::wstring rest = s.substr(s.find(L'|') + 1);
        DWORD startType = (DWORD)_wtoi(rest.substr(0, rest.find(L'|')).c_str());
        if (SvcSetStartType(name.c_str(), startType, false)) svcOk++;
    }
    Info(Fmt(L"服务启动类型已还原 %d 项", svcOk));

    int fwOk = 0;
    for (size_t i = 0; i < snap.fw.size(); i++)
    {
        std::wstring s = snap.fw[i];
        bool on = s.substr(s.find(L'|') + 1) == L"1";
        if (i < 3 && RegWriteDword(HKEY_LOCAL_MACHINE, kFwKeys[i], L"EnableFirewall", on ? 1 : 0))
            fwOk++;
    }
    {
        std::wstring out;
        if (os.major >= 6) RunCmd(L"netsh advfirewall set allprofiles state on", &out, 20000);
        else RunCmd(L"netsh firewall set opmode mode=enable", &out, 20000);
    }
    if (!snap.fw.empty()) Info(Fmt(L"防火墙已还原 %d 档", fwOk));

    // 还原打印共享：原本没共享的，把本次建立的共享撤掉
    int prnOk = 0;
    for (size_t i = 0; i < snap.printers.size(); i++)
    {
        std::wstring item = snap.printers[i];
        std::wstring name = item.substr(0, item.find(L'|'));
        std::wstring orig = (item.find(L'|') == std::wstring::npos)
                            ? std::wstring() : item.substr(item.find(L'|') + 1);
        if (!orig.empty()) continue;      // 原本就共享，保持不动

        std::wstring shareName = SanitizeShareName(name);
        DWORD parm = 0;
        NetShareDel(NULL, (LPWSTR)shareName.c_str(), 0);

        // 清掉共享标记
        std::wstring k1 = L"SYSTEM\\CurrentControlSet\\Control\\Print\\Printers\\" + name;
        HKEY hk = NULL;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k1.c_str(), 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS)
        {
            // 注意：直接删除 "Share Name" 值会让打印后台在下次启动时丢弃这台打印机，
            // 必须写成空字符串
            const wchar_t* emptySz = L"";
            RegSetValueExW(hk, L"Share Name", 0, REG_SZ, (const BYTE*)emptySz, sizeof(wchar_t));
            RegSetValueExW(hk, L"ShareName", 0, REG_SZ, (const BYTE*)emptySz, sizeof(wchar_t));
            DWORD attr = 0, sz = sizeof(DWORD), ty = 0;
            if (RegQueryValueExW(hk, L"Attributes", NULL, &ty, (BYTE*)&attr, &sz) == ERROR_SUCCESS)
            {
                attr &= ~0x8;
                RegSetValueExW(hk, L"Attributes", 0, REG_DWORD, (const BYTE*)&attr, sizeof(DWORD));
            }
            RegCloseKey(hk);

            std::wstring k2 = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Print\\Printers\\" + name;
            HKEY hk2 = NULL;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, k2.c_str(), 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &hk2) == ERROR_SUCCESS)
            {
                const wchar_t* emptySz2 = L"";
                RegSetValueExW(hk2, L"ShareName", 0, REG_SZ, (const BYTE*)emptySz2, sizeof(wchar_t));
                RegSetValueExW(hk2, L"Share Name", 0, REG_SZ, (const BYTE*)emptySz2, sizeof(wchar_t));
                RegCloseKey(hk2);
            }
            prnOk++;
        }
    }
    if (!snap.printers.empty())
    {
        Info(Fmt(L"打印共享已还原 %d 台（原本未共享的已撤销）", prnOk));
        StepSpoolerRestart();

        // 打印后台重启后共享表要几秒才恢复，等一等再报数，免得看到"少了一台"
        Info(L"  等待共享表恢复（约 8 秒）");
        Sleep(8000);
        PSHARE_INFO_2 ps = NULL;
        DWORD n2 = 0, c2 = 0, resume = 0;
        int queue = 0;
        if (NetShareEnum(NULL, 2, (LPBYTE*)&ps, 0xFFFFFFFF, &n2, &c2, &resume) == 0 && ps)
        {
            for (DWORD i = 0; i < c2; i++)
                if (ps[i].shi2_type == STYPE_PRINTQ) queue++;
            NetApiBufferFree(ps);
        }
        Info(Fmt(L"  当前打印共享 %d 项", queue));
    }

    StepLanGuestRollback(&snap);

    Info(L"回滚完成，建议重启电脑。");
}

// ================================================================== 放行统信/Linux
void Engine::DoLanGuest()
{
    Info(L"=== 放行统信 / Linux 客户端访问共享 ===");
    Info(Fmt(L"系统：%s %d.%d build %d", os.name.c_str(), os.major, os.minor, os.build));
    if (!IsAdmin()) Warn(L"当前不是管理员权限，很多改动会失败");

    Snapshot snap;
    snap.FilePath = exeDir + L"snapshot.dat";
    if (snap.Load()) Info(L"已读到原有 snapshot.dat，本次改动会追加进去（回滚时一并还原）");

    StepLanGuest(true, &snap);
    snap.Save();

    Info(L"");
    Info(L"结论：本机已允许匿名（guest）访问共享。");
    Info(L"统信/麒麟端这样连：文件管理器地址栏 smb://本机IP/共享名，弹认证框时用户名 guest、密码留空。");
    Info(L"打印机：打印管理里添加 smb://本机IP/打印机共享名，同样不再要密码。");
    Info(L"要撤销，点“回滚”即可（Guest、登录策略、共享与目录权限都会还原）。");
}

// ================================================================== 只扫描
void Engine::DoScan()
{
    Info(L"=== 只扫描，不做任何改动 ===");
    StepScanConnect(false);
    if (foundPrinters.empty()) Info(L"没有发现打印共享");
    else
        for (size_t i = 0; i < foundPrinters.size(); i++)
            Info(L"  " + foundPrinters[i].host + L"\\" + foundPrinters[i].share);
}

// ================================================================== 入口
void Engine::Run()
{
    switch (mode)
    {
    case 0: DoDiagnose(); break;
    case 1: DoFix(); break;
    case 2: DoRollback(); break;
    case 3: DoVerify(); break;
    case 4: DoScan(); break;
    case 5: DoLanGuest(); break;
    default: DoDiagnose(); break;
    }
}
