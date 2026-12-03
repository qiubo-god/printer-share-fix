// 打印机共享修复器 —— 原生 Win32 引擎（XP ~ 26H2 全平台）
#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <lm.h>
#include <winspool.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <vector>

#include "pf_core.h"

// ------------------------------------------------------------------ 编码
std::string WideToUtf8(const std::wstring& w)
{
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), NULL, 0, NULL, NULL);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), (char*)s.data(), n, NULL, NULL);
    return s;
}

std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), (wchar_t*)w.data(), n);
    return w;
}

std::wstring AnsiToWide(const std::string& s)
{
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), NULL, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), (int)s.size(), (wchar_t*)w.data(), n);
    return w;
}

std::wstring Fmt(const wchar_t* fmt, ...)
{
    wchar_t buf[2048];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 2047, fmt, ap);
    va_end(ap);
    buf[2047] = 0;
    return std::wstring(buf);
}

// ------------------------------------------------------------------ 日志
Logger g_log;

void Logger::Init(const std::wstring& path)
{
    InitializeCriticalSection(&cs);
    file = path;
    DeleteFileW(path.c_str());
}

void Logger::Add(const std::wstring& s)
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t ts[64];
    wsprintfW(ts, L"[%02d:%02d:%02d] ", st.wHour, st.wMinute, st.wSecond);
    std::wstring line = std::wstring(ts) + s;

    EnterCriticalSection(&cs);
    lines.push_back(line);
    if (!file.empty())
    {
        FILE* f = _wfopen(file.c_str(), L"ab");
        if (f)
        {
            std::string u8 = WideToUtf8(line + L"\r\n");
            fwrite(u8.c_str(), 1, u8.size(), f);
            fclose(f);
        }
    }
    LeaveCriticalSection(&cs);
}

void Logger::AddRaw(const std::wstring& s)
{
    EnterCriticalSection(&cs);
    lines.push_back(s);
    LeaveCriticalSection(&cs);
}

void Logger::Snapshot(size_t& idx, std::vector<std::wstring>& out)
{
    EnterCriticalSection(&cs);
    for (size_t i = idx; i < lines.size(); i++) out.push_back(lines[i]);
    idx = lines.size();
    LeaveCriticalSection(&cs);
}

size_t Logger::Count()
{
    EnterCriticalSection(&cs);
    size_t n = lines.size();
    LeaveCriticalSection(&cs);
    return n;
}

// ------------------------------------------------------------------ 外部命令
int RunCmd(const std::wstring& cmdline, std::wstring* out, DWORD timeoutMs)
{
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring full = std::wstring(sys) + L"\\cmd.exe /c " + cmdline;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;

    std::wstring tmp;
    if (out)
    {
        wchar_t tp[MAX_PATH];
        GetTempPathW(MAX_PATH, tp);
        tmp = std::wstring(tp) + L"pfcmd.txt";
        DeleteFileW(tmp.c_str());
        full += L" > \"" + tmp + L"\" 2>&1";
    }

    if (!CreateProcessW(NULL, (LPWSTR)full.c_str(), NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return -1;

    DWORD wr = WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD code = 0;
    if (wr == WAIT_TIMEOUT)
    {
        TerminateProcess(pi.hProcess, 1);
        code = (DWORD)-2;
    }
    else GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (out && !tmp.empty())
    {
        FILE* f = _wfopen(tmp.c_str(), L"rb");
        if (f)
        {
            std::string data;
            char buf[4096];
            size_t n;
            while ((n = fread(buf, 1, 4096, f)) > 0) data.append(buf, n);
            fclose(f);
            *out = AnsiToWide(data);
        }
        DeleteFileW(tmp.c_str());
    }
    return (int)code;
}

// ------------------------------------------------------------------ 系统识别
OsInfo DetectOs()
{
    OsInfo o;
    o.major = 0; o.minor = 0; o.build = 0;
    o.platformId = 0;
    o.sp[0] = 0;
    o.xp = o.win7 = o.win8plus = o.win10 = o.win11 = o.win11New = false;

    typedef NTSTATUS(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOW vi;
    ZeroMemory(&vi, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (nt)
    {
        RtlGetVersionFn fn = (RtlGetVersionFn)GetProcAddress(nt, "RtlGetVersion");
        if (fn) fn((PRTL_OSVERSIONINFOW)&vi);
    }

    if (vi.dwBuildNumber == 0)
    {
        OSVERSIONINFOEXW ex;
        ZeroMemory(&ex, sizeof(ex));
        ex.dwOSVersionInfoSize = sizeof(ex);
        GetVersionExW((LPOSVERSIONINFOW)&ex);
        vi.dwMajorVersion = ex.dwMajorVersion;
        vi.dwMinorVersion = ex.dwMinorVersion;
        vi.dwBuildNumber = ex.dwBuildNumber;
        vi.dwPlatformId = ex.dwPlatformId;
    }

    o.major = (int)vi.dwMajorVersion;
    o.minor = (int)vi.dwMinorVersion;
    o.build = (int)vi.dwBuildNumber;
    o.platformId = vi.dwPlatformId;
    wcsncpy(o.sp, vi.szCSDVersion, 127);
    o.sp[127] = 0;

    o.xp = (o.major == 5 && (o.minor == 1 || o.minor == 2));
    o.win7 = (o.major == 6 && o.minor == 1);
    o.win8plus = (o.major >= 6 && o.minor >= 2) || o.major >= 7;
    o.win10 = (o.major == 10 && o.build >= 10240);
    o.win11 = (o.major == 10 && o.build >= 22000);
    o.win11New = (o.major == 10 && o.build >= 26100);

    if (o.xp) o.name = o.minor == 1 ? L"Windows XP" : L"Windows Server 2003";
    else if (o.major == 6 && o.minor == 0) o.name = L"Windows Vista / Server 2008";
    else if (o.major == 6 && o.minor == 1) o.name = L"Windows 7 / Server 2008 R2";
    else if (o.major == 6 && o.minor == 2) o.name = L"Windows 8 / Server 2012";
    else if (o.major == 6 && o.minor == 3) o.name = L"Windows 8.1 / Server 2012 R2";
    else if (o.win11) o.name = L"Windows 11";
    else if (o.win10) o.name = L"Windows 10";
    else o.name = L"Windows";

    return o;
}

bool IsAdmin()
{
    HANDLE h;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h)) return false;
    bool admin = false;

    BOOL elevated = FALSE;
    DWORD sz = 0;
    if (GetTokenInformation(h, TokenElevation, &elevated, sizeof(elevated), &sz))
        admin = elevated != FALSE;
    else
    {
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        PSID sid = NULL;
        if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                     0, 0, 0, 0, 0, 0, &sid))
        {
            BOOL member = FALSE;
            CheckTokenMembership(NULL, sid, &member);
            admin = member != FALSE;
            FreeSid(sid);
        }
    }
    CloseHandle(h);
    return admin;
}

// ------------------------------------------------------------------ 动作表
const RegAction REG_ACTIONS[] =
{
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LimitBlankPasswordUse", 0, 0, 0, 0, L"允许空密码账户访问" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RestrictAnonymous", 0, 0, 0, 0, L"允许匿名连接" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RestrictAnonymousSAM", 0, 0, 0, 0, L"允许匿名枚举账户" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"everyoneincludesanonymous", 0, 1, 0, 0, L"匿名包含 Everyone" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"forceguest", 0, 1, 0, 0, L"网络访问走来宾模式" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LmCompatibilityLevel", 0, 1, 0, 0, L"允许 LM/NTLM 协商" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", L"NtlmMinClientSec", 0, 0, 0, 0, L"取消 NTLM 最低强度" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0", L"NtlmMinServerSec", 0, 0, 0, 0, L"取消 NTLM 最低强度" },
    { L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"RestrictNullSessAccess", 0, 0, 0, 0, L"允许空会话访问共享" },
    { L"SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", L"AutoShareWks", 0, 1, 0, 0, L"恢复默认共享" },
    { L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"EnableSecuritySignature", 0, 0, 0, 0, L"关闭 SMB 签名" },
    { L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"RequireSecuritySignature", 0, 0, 0, 0, L"不要求 SMB 签名" },
    // Win10 1709 起客户端默认禁止“未经身份验证的来宾访问”，不打开就是那句
    // “组织的安全策略阻止未经身份验证的来宾访问”，而且会逼你输账号。
    // 服务参数和组策略两处都要写，组策略优先级更高。
    { L"SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters", L"AllowInsecureGuestAuth", 0, 1, 6, 0, L"允许来宾/匿名访问共享（客户端）" },
    { L"SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation", L"AllowInsecureGuestAuth", 0, 1, 6, 0, L"同上（组策略位置，优先）" },
    { L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"LocalAccountTokenFilterPolicy", 0, 1, 6, 0, L"允许远程使用本地账户完全权限" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Print", L"RpcAuthnLevelPrivacyEnabled", 0, 0, 10, 19041, L"关闭打印 RPC 隐私认证（0x11b 元凶）" },
    { L"SYSTEM\\CurrentControlSet\\Control\\Print", L"WindowsProtectedPrintMode", 0, 0, 10, 26000, L"关闭受保护打印模式（24H2 起的新拦截）" },
    { L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint", L"RestrictDriverInstallationToAdministrators", 0, 0, 6, 0, L"允许普通用户装打印驱动" },
    { L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint", L"NoWarningNoElevationOnInstall", 0, 1, 6, 0, L"安装驱动不弹警告" },
    { L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint", L"UpdatePromptSettings", 0, 0, 6, 0, L"不弹驱动更新提示" },
};

const int REG_ACTION_COUNT = sizeof(REG_ACTIONS) / sizeof(REG_ACTIONS[0]);

const SvcAction SVC_ACTIONS[] =
{
    { L"LanmanServer", 0, L"文件与打印共享服务" },
    { L"LanmanWorkstation", 0, L"网络客户端" },
    { L"Spooler", 0, L"打印后台处理" },
    { L"RpcSs", 0, L"RPC 远程调用" },
    { L"PlugPlay", 0, L"即插即用" },
    // 以下 6 个（Browser/FDResPub/fdPHost/SSDPSRV/upnphost/Netman）已移除：
    // 它们是网络发现与 UPnP 广播，一打开，“设备和打印机”里就会灌满
    // 局域网里其他电脑和打印机设备；打印共享完全不依赖它们（走 SMB 445 直连）。
    { L"Dnscache", 6, L"DNS 客户端缓存" },
    { L"lmhosts", 5, L"NetBIOS 名称解析" },
};

const int SVC_ACTION_COUNT = sizeof(SVC_ACTIONS) / sizeof(SVC_ACTIONS[0]);

// ------------------------------------------------------------------ 注册表
bool RegWriteDword(HKEY root, const std::wstring& path, const wchar_t* name, DWORD v)
{
    HKEY k;
    DWORD disp = 0;
    if (RegCreateKeyExW(root, path.c_str(), 0, NULL, 0,
                        KEY_WRITE | KEY_WOW64_64KEY, NULL, &k, &disp) != ERROR_SUCCESS)
        return false;
    bool ok = RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v)) == ERROR_SUCCESS;
    RegCloseKey(k);
    return ok;
}

bool RegReadValue(HKEY root, const std::wstring& path, const wchar_t* name,
                  DWORD* type, std::vector<BYTE>* data, bool* exists)
{
    HKEY k;
    *exists = false;
    if (RegOpenKeyExW(root, path.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return false;

    DWORD sz = 0;
    LONG r = RegQueryValueExW(k, name, NULL, type, NULL, &sz);
    if (r != ERROR_SUCCESS) { RegCloseKey(k); return true; }

    if (data)
    {
        data->resize(sz + 8);
        DWORD got = sz;
        RegQueryValueExW(k, name, NULL, type, data->data(), &got);
        data->resize(got);
    }
    *exists = true;
    RegCloseKey(k);
    return true;
}

// ------------------------------------------------------------------ 快照读写
bool Snapshot::Load()
{
    FILE* f = _wfopen(FilePath.c_str(), L"rb");
    if (!f) return false;
    std::string data;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) data.append(buf, n);
    fclose(f);

    std::wstring w = Utf8ToWide(data);
    size_t pos = 0;
    while (pos < w.size())
    {
        size_t e = w.find(L'\n', pos);
        if (e == std::wstring::npos) e = w.size();
        std::wstring line = w.substr(pos, e - pos);
        pos = e + 1;
        while (!line.empty() && (line[line.size() - 1] == L'\r')) line.erase(line.size() - 1);
        if (line.empty() || line[0] == L'#') continue;

        std::vector<std::wstring> parts;
        std::wstring cur;
        for (size_t i = 0; i < line.size(); i++)
        {
            if (line[i] == L'|') { parts.push_back(cur); cur.clear(); }
            else cur += line[i];
        }
        parts.push_back(cur);

        if (parts[0] == L"REG" && parts.size() >= 6)
        {
            SnapEntry s;
            s.path = parts[1];
            s.name = parts[2];
            s.type = (DWORD)_wtoi(parts[3].c_str());
            s.exists = parts[4] == L"1";
            s.value = parts[5];
            regs.push_back(s);
        }
        else if (parts[0] == L"SVC" && parts.size() >= 4)
            svcs.push_back(parts[1] + L"|" + parts[2] + L"|" + parts[3]);
        else if (parts[0] == L"FW" && parts.size() >= 3)
            fw.push_back(parts[1] + L"|" + parts[2]);
        else if (parts[0] == L"PRN" && parts.size() >= 3)
            printers.push_back(parts[1] + L"|" + parts[2]);
        else if (parts[0] == L"LX" && parts.size() >= 2)
        {
            std::wstring rest = parts[1];
            for (size_t k = 2; k < parts.size(); k++) rest += L"|" + parts[k];
            lx.push_back(rest);
        }
    }
    return true;
}

void Snapshot::Save()
{
    std::wstring w = L"#PSF2\n";
    for (size_t i = 0; i < regs.size(); i++)
    {
        SnapEntry& s = regs[i];
        w += Fmt(L"REG|%s|%s|%u|%d|%s|\n", s.path.c_str(), s.name.c_str(), s.type,
                 s.exists ? 1 : 0, s.value.c_str());
    }
    for (size_t i = 0; i < svcs.size(); i++) w += L"SVC|" + svcs[i] + L"\n";
    for (size_t i = 0; i < fw.size(); i++) w += L"FW|" + fw[i] + L"\n";
    for (size_t i = 0; i < printers.size(); i++) w += L"PRN|" + printers[i] + L"\n";
    for (size_t i = 0; i < lx.size(); i++) w += L"LX|" + lx[i] + L"\n";

    FILE* f = _wfopen(FilePath.c_str(), L"wb");
    if (f)
    {
        std::string u8 = WideToUtf8(w);
        fwrite(u8.c_str(), 1, u8.size(), f);
        fclose(f);
    }
}

// ------------------------------------------------------------------ 服务操作
bool SvcSetAuto(const wchar_t* name, bool start)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return false; }

    bool ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                   SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL) != 0;

    bool running = false;
    SERVICE_STATUS st;
    if (QueryServiceStatus(svc, &st)) running = st.dwCurrentState == SERVICE_RUNNING;

    if (start && !running)
    {
        if (StartServiceW(svc, 0, NULL))
        {
            for (int i = 0; i < 20; i++)
            {
                Sleep(250);
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) { running = true; break; }
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok && (running || !start);
}

bool SvcQuery(const wchar_t* name, DWORD* startType, bool* running)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
    if (!svc) { CloseServiceHandle(scm); return false; }

    bool ok = false;
    DWORD needed = 0;
    QueryServiceConfigW(svc, NULL, 0, &needed);
    if (needed)
    {
        QUERY_SERVICE_CONFIGW* cfg = (QUERY_SERVICE_CONFIGW*)malloc(needed);
        if (cfg && QueryServiceConfigW(svc, cfg, needed, &needed))
        {
            if (startType) *startType = cfg->dwStartType;
            ok = true;
        }
        if (cfg) free(cfg);
    }
    SERVICE_STATUS st;
    if (running) *running = QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING;

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

// ------------------------------------------------------------------ 服务启动类型还原
bool SvcSetStartType(const wchar_t* name, DWORD startType, bool start)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_CHANGE_CONFIG | SERVICE_START);
    if (!svc) { CloseServiceHandle(scm); return false; }

    bool ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, startType,
                                   SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, NULL) != 0;
    if (start) StartServiceW(svc, 0, NULL);

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

// ------------------------------------------------------------------ 步骤：服务
void Engine::StepServices(bool apply, Snapshot* snap)
{
    Info(L"=== 服务 ===");
    for (int i = 0; i < SVC_ACTION_COUNT; i++)
    {
        const SvcAction& a = SVC_ACTIONS[i];
        if (a.minMajor && os.major < a.minMajor) continue;

        DWORD startType = 0;
        bool running = false;
        if (!SvcQuery(a.name, &startType, &running))
        {
            Skip(Fmt(L"%s 不存在于本系统（%s）", a.name, a.note));
            continue;
        }

        if (snap) snap->svcs.push_back(Fmt(L"%s|%u|%d", a.name, startType, running ? 1 : 0));

        if (apply)
        {
            if (SvcSetAuto(a.name, true)) Info(Fmt(L"  %s —— 已设为自动并运行（%s）", a.name, a.note));
            else
            {
                DWORD st2 = 0;
                bool run2 = false;
                if (SvcQuery(a.name, &st2, &run2) && run2)
                    Info(Fmt(L"  %s —— 受系统保护，已在运行（%s）", a.name, a.note));
                else Warn(Fmt(L"  %s —— 设置失败（%s）", a.name, a.note));
            }
        }
        else
        {
            if (running) Pass(Fmt(L"%s 运行中（%s）", a.name, a.note));
            else Fail(Fmt(L"%s 未运行（%s）", a.name, a.note));
        }
    }
}

// ------------------------------------------------------------------ 步骤：注册表
void Engine::StepRegistry(bool apply, Snapshot* snap)
{
    Info(L"=== 注册表策略 ===");

    static const wchar_t* keyList[] =
    {
        L"RpcAuthnLevelPrivacyEnabled", L"WindowsProtectedPrintMode", L"AllowInsecureGuestAuth",
        L"RestrictDriverInstallationToAdministrators", L"LimitBlankPasswordUse", L"forceguest",
        L"everyoneincludesanonymous", L"LocalAccountTokenFilterPolicy"
    };

    for (int i = 0; i < REG_ACTION_COUNT; i++)
    {
        const RegAction& a = REG_ACTIONS[i];
        if (a.minMajor && os.major < a.minMajor) continue;
        if (a.minBuild && os.build < a.minBuild) continue;

        DWORD t = 0;
        std::vector<BYTE> data;
        bool exists = false;
        RegReadValue(HKEY_LOCAL_MACHINE, a.path, a.name, &t, &data, &exists);

        if (snap)
        {
            SnapEntry e;
            e.path = a.path;
            e.name = a.name;
            e.type = t;
            e.exists = exists;
            if (exists && t == REG_DWORD && data.size() >= 4)
                e.value = Fmt(L"%u", *(DWORD*)data.data());
            else e.value = L"";
            snap->regs.push_back(e);
        }

        if (apply)
        {
            if (RegWriteDword(HKEY_LOCAL_MACHINE, a.path, a.name, a.dw))
                Info(Fmt(L"  %s = %u  （%s）", a.name, a.dw, a.note));
            else
                Warn(Fmt(L"  %s 写入失败（可能被组策略锁定）", a.name));
            continue;
        }

        // 诊断模式：只报关键项
        bool isKey = false;
        for (size_t k = 0; k < sizeof(keyList) / sizeof(keyList[0]); k++)
            if (wcscmp(keyList[k], a.name) == 0) isKey = true;
        if (!isKey) continue;

        if (!exists)
        {
            if (a.dw == 0) Pass(Fmt(L"%s 未设置（默认即为关闭）", a.name));
            else Warn(Fmt(L"%s 未设置（%s）", a.name, a.note));
        }
        else if (t == REG_DWORD && data.size() >= 4)
        {
            DWORD v = *(DWORD*)data.data();
            if (v == a.dw) Pass(Fmt(L"%s = %u  （%s）", a.name, v, a.note));
            else Warn(Fmt(L"%s = %u  （期望 %u，%s）", a.name, v, a.dw, a.note));
        }
    }
}
