// 打印机共享修复器 —— 统信/Linux 客户端放行
// 目的：让 Linux 系客户端（统信 UOS、麒麟、Ubuntu 等）用匿名身份访问本机共享，
//       不必在弹框里输入 Windows 账号密码。
// 做法：启用 Guest + 从“拒绝从网络访问”名单摘掉 + 共享权限与 NTFS 权限放行 Everyone。
// 所有改动动手前记录进 snapshot.dat，可回滚。

#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <windows.h>
#include <lm.h>
#include <lmaccess.h>
#include <aclapi.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <stdio.h>
#include "pf_core.h"

static const wchar_t* kDenyNetRight = L"SeDenyNetworkLogonRight";

static bool Port445()
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return false;
    sockaddr_in a;
    ZeroMemory(&a, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(445);
    a.sin_addr.S_un.S_addr = inet_addr("127.0.0.1");
    bool ok = (connect(s, (sockaddr*)&a, sizeof(a)) == 0);
    closesocket(s);
    return ok;
}

// 取 Everyone 的 SID，buf 由调用方提供且需在调用期间有效
static PSID EveryoneSid(BYTE* buf, DWORD* cb)
{
    *cb = SECURITY_MAX_SID_SIZE;
    if (!CreateWellKnownSid(WinWorldSid, NULL, (PSID)buf, cb)) return NULL;
    return (PSID)buf;
}

// ---------------------------------------------------------------- Guest 账户
static bool GetGuestSid(PSID* out)
{
    *out = NULL;
    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    DWORD cb = sizeof(sidBuf);
    wchar_t dom[128];
    DWORD domLen = 128;
    SID_NAME_USE use;
    if (!LookupAccountNameW(NULL, L"Guest", (PSID)sidBuf, &cb, dom, &domLen, &use))
        return false;
    PSID sid = (PSID)LocalAlloc(LPTR, cb);
    if (!sid) return false;
    CopyMemory(sid, sidBuf, cb);
    *out = sid;
    return true;
}

static bool GetGuestFlags(DWORD* flags, bool* enabled)
{
    LPUSER_INFO_1 ui = NULL;
    if (NetUserGetInfo(NULL, L"Guest", 1, (LPBYTE*)&ui) != NERR_Success || !ui) return false;
    *flags = ui->usri1_flags;
    *enabled = (ui->usri1_flags & UF_ACCOUNTDISABLE) == 0;
    NetApiBufferFree(ui);
    return true;
}

static DWORD SetGuestEnabled(bool enable, DWORD origFlags)
{
    DWORD flags = origFlags;
    if (enable) flags &= ~UF_ACCOUNTDISABLE;
    else        flags |= UF_ACCOUNTDISABLE;
    USER_INFO_1008 ui;
    ZeroMemory(&ui, sizeof(ui));
    ui.usri1008_flags = flags;
    return NetUserSetInfo(NULL, L"Guest", 1008, (LPBYTE)&ui, NULL);
}

// ---------------------------------------------------------------- LSA 网络登录权
static LSA_HANDLE OpenPol()
{
    LSA_OBJECT_ATTRIBUTES oa;
    ZeroMemory(&oa, sizeof(oa));
    LSA_HANDLE h = NULL;
    if (LsaOpenPolicy(NULL, &oa, POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION | POLICY_CREATE_ACCOUNT, &h) != 0) return NULL;
    return h;
}

static bool GuestInDenyList(bool* inList, ULONG* stOut)
{
    *inList = false;
    if (stOut) *stOut = 0;
    LSA_HANDLE h = OpenPol();
    if (!h) { if (stOut) *stOut = 0xFFFFFFFF; return false; }
    PSID guest = NULL;
    if (!GetGuestSid(&guest)) { LsaClose(h); if (stOut) *stOut = 0xFFFFFFFE; return false; }

    LSA_UNICODE_STRING right;
    right.Buffer = (PWSTR)kDenyNetRight;
    right.Length = (USHORT)(wcslen(kDenyNetRight) * sizeof(wchar_t));
    right.MaximumLength = right.Length + sizeof(wchar_t);

    PLSA_ENUMERATION_INFORMATION info = NULL;
    ULONG count = 0;
    LSA_ENUMERATION_HANDLE eh = 0;
    bool ok = true;
    NTSTATUS st = LsaEnumerateAccountsWithUserRight(h, &right, (void**)&info, &count);
    if (stOut) *stOut = (ULONG)st;
    if (st == 0)
    {
        for (ULONG i = 0; i < count; i++)
            if (info[i].Sid && EqualSid(info[i].Sid, guest)) { *inList = true; break; }
        LsaFreeMemory(info);
    }
    else if (st != (NTSTATUS)0x8000001A) ok = false;   // 只有 STATUS_NO_MORE_ENTRIES 才算名单为空
    LocalFree(guest);
    LsaClose(h);
    return ok;
}

static bool GuestDenySet(bool deny, ULONG* stOut)
{
    if (stOut) *stOut = 0;
    LSA_HANDLE h = OpenPol();
    if (!h) return false;
    PSID guest = NULL;
    if (!GetGuestSid(&guest)) { LsaClose(h); if (stOut) *stOut = 0xFFFFFFFE; return false; }

    LSA_UNICODE_STRING right;
    right.Buffer = (PWSTR)kDenyNetRight;
    right.Length = (USHORT)(wcslen(kDenyNetRight) * sizeof(wchar_t));
    right.MaximumLength = right.Length + sizeof(wchar_t);

    NTSTATUS st = deny ? LsaAddAccountRights(h, guest, &right, 1)
                       : LsaRemoveAccountRights(h, guest, FALSE, &right, 1);
    if (stOut) *stOut = (ULONG)st;
    bool ok = (st == 0);
    LocalFree(guest);
    LsaClose(h);
    return ok;
}

// ---------------------------------------------------------------- 共享 SD
static bool GetShareSddl(const std::wstring& name, std::wstring* sddl)
{
    PSHARE_INFO_502 psi = NULL;
    if (NetShareGetInfo(NULL, (LPWSTR)name.c_str(), 502, (LPBYTE*)&psi) != NERR_Success || !psi)
        return false;
    bool ok = false;
    LPWSTR str = NULL;
    if (psi->shi502_security_descriptor &&
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            psi->shi502_security_descriptor, SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &str, NULL))
    {
        *sddl = str;
        LocalFree(str);
        ok = true;
    }
    NetApiBufferFree(psi);
    return ok;
}

static bool OpenShareToEveryone(const std::wstring& name, DWORD* errCode)
{
    if (errCode) *errCode = 0;
    PSHARE_INFO_502 psi = NULL;
    DWORD rc = NetShareGetInfo(NULL, (LPWSTR)name.c_str(), 502, (LPBYTE*)&psi);
    if (rc != NERR_Success || !psi) { if (errCode) *errCode = rc; return false; }

    // 走 SDDL 路线：原 SD 转字符串 -> 只把 DACL 段换成 Everyone/Administrators 全权限
    // -> 再转回自相对 SD 提交。绕开手工拼 SECURITY_DESCRIPTOR 的坑。
    std::wstring sddl;
    LPWSTR str = NULL;
    if (!psi->shi502_security_descriptor ||
        !ConvertSecurityDescriptorToStringSecurityDescriptorW(psi->shi502_security_descriptor,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &str, NULL))
    {
        if (errCode) *errCode = GetLastError();
        NetApiBufferFree(psi);
        return false;
    }
    sddl = str;
    LocalFree(str);

    std::wstring head, tail;
    size_t d = sddl.find(L"D:");
    if (d == std::wstring::npos) { head = sddl; }
    else
    {
        head = sddl.substr(0, d);
        size_t j = d + 2;
        while (j + 1 < sddl.size())
        {
            wchar_t c = sddl[j];
            if ((c == L'O' || c == L'G' || c == L'S') && sddl[j + 1] == L':') break;
            j++;
        }
        if (j + 1 < sddl.size()) tail = sddl.substr(j);
    }
    std::wstring newsd = head + L"D:(A;;GA;;;WD)(A;;GA;;;BA)" + tail;

    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(newsd.c_str(), SDDL_REVISION_1, &sd, NULL))
    {
        if (errCode) *errCode = GetLastError();
        NetApiBufferFree(psi);
        return false;
    }

    PSECURITY_DESCRIPTOR old = psi->shi502_security_descriptor;
    psi->shi502_security_descriptor = sd;
    rc = NetShareSetInfo(NULL, (LPWSTR)name.c_str(), 502, (LPBYTE)psi, NULL);
    psi->shi502_security_descriptor = old;
    if (errCode) *errCode = rc;
    LocalFree(sd);
    NetApiBufferFree(psi);
    return rc == NERR_Success;
}

static bool RestoreShareSddl(const std::wstring& name, const std::wstring& sddl)
{
    PSHARE_INFO_502 psi = NULL;
    if (NetShareGetInfo(NULL, (LPWSTR)name.c_str(), 502, (LPBYTE*)&psi) != NERR_Success || !psi)
        return false;
    PSECURITY_DESCRIPTOR sd = NULL;
    bool ok = false;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, NULL))
    {
        PSECURITY_DESCRIPTOR old = psi->shi502_security_descriptor;
        psi->shi502_security_descriptor = sd;
        ok = (NetShareSetInfo(NULL, (LPWSTR)name.c_str(), 502, (LPBYTE)psi, NULL) == NERR_Success);
        psi->shi502_security_descriptor = old;
        LocalFree(sd);
    }
    NetApiBufferFree(psi);
    return ok;
}

// ---------------------------------------------------------------- 磁盘共享 / NTFS
static void ListDiskShares(std::vector<std::wstring>* names, std::vector<std::wstring>* paths)
{
    PSHARE_INFO_2 psi = NULL;
    DWORD n = 0, c = 0, resume = 0;
    if (NetShareEnum(NULL, 2, (LPBYTE*)&psi, MAX_PREFERRED_LENGTH, &n, &c, &resume) != NERR_Success || !psi)
        return;
    for (DWORD i = 0; i < c; i++)
    {
        if (psi[i].shi2_type != STYPE_DISKTREE) continue;
        std::wstring nm = psi[i].shi2_netname ? psi[i].shi2_netname : L"";
        if (nm.empty() || nm[nm.size() - 1] == L'$') continue;
        names->push_back(nm);
        if (paths) paths->push_back(psi[i].shi2_path ? psi[i].shi2_path : L"");
    }
    NetApiBufferFree(psi);
}

static bool GetPathSddl(const std::wstring& path, std::wstring* sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    if (GetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd) != ERROR_SUCCESS)
        return false;
    bool ok = false;
    LPWSTR str = NULL;
    if (ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION, &str, NULL))
    {
        *sddl = str;
        LocalFree(str);
        ok = true;
    }
    LocalFree(sd);
    return ok;
}

static DWORD OpenPathToEveryone(const std::wstring& path)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PACL dacl = NULL;
    DWORD gerr = GetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT,
                              DACL_SECURITY_INFORMATION, NULL, NULL, &dacl, NULL, &sd);
    if (gerr != ERROR_SUCCESS) return gerr;

    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    DWORD cb = 0;
    PSID everyone = EveryoneSid(sidBuf, &cb);
    DWORD ok = 0;
    if (!everyone) ok = ERROR_INVALID_SID;
    else
    {
        EXPLICIT_ACCESSW ea;
        ZeroMemory(&ea, sizeof(ea));
        ea.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_WELL_KNOWN_GROUP;
        ea.Trustee.ptstrName = (LPWSTR)everyone;

        PACL newAcl = NULL;
        ok = SetEntriesInAclW(1, &ea, dacl, &newAcl);
        if (ok == ERROR_SUCCESS && newAcl)
        {
            DWORD sp = SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT,
                                        DACL_SECURITY_INFORMATION, NULL, NULL, newAcl, NULL);
            if (sp != ERROR_SUCCESS) ok = sp;
            LocalFree(newAcl);
        }
        else if (ok == ERROR_SUCCESS) ok = ERROR_INVALID_ACL;
    }
    LocalFree(sd);
    return ok;
}

static bool RestorePathSddl(const std::wstring& path, const std::wstring& sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, NULL))
        return false;
    PACL dacl = NULL;
    BOOL present = FALSE, def = FALSE;
    GetSecurityDescriptorDacl(sd, &present, &dacl, &def);
    bool ok = (SetNamedSecurityInfoW((LPWSTR)path.c_str(), SE_FILE_OBJECT,
                                     DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL) == ERROR_SUCCESS);
    LocalFree(sd);
    return ok;
}

// 快照去重：同一个对象只记第一次（回滚时还原到最早基线）
static std::wstring SnapKey(const std::wstring& l)
{
    size_t p1 = l.find(L'|');
    if (p1 == std::wstring::npos) return l;
    std::wstring head = l.substr(0, p1);
    if (head == L"GUEST" || head == L"DENY") return head;
    size_t p2 = l.find(L'|', p1 + 1);
    if (p2 == std::wstring::npos) return l;
    return l.substr(0, p2);
}

static void SnapSet(std::vector<std::wstring>* v, const std::wstring& line)
{
    std::wstring key = SnapKey(line);
    for (size_t i = 0; i < v->size(); i++)
        if (SnapKey((*v)[i]) == key) return;
    v->push_back(line);
}

// ---------------------------------------------------------------- 主步骤
void Engine::StepLanGuest(bool apply, Snapshot* snap)
{
    Info(L"=== 统信 / Linux 客户端放行 ===");
    if (!IsAdmin()) Warn(L"当前不是管理员权限，Guest 与权限相关改动会失败");

    DWORD flags = 0;
    bool enabled = false;
    if (!GetGuestFlags(&flags, &enabled))
    {
        Fail(L"读不到 Guest 账户状态");
        return;
    }
    if (snap) SnapSet(&snap->lx, Fmt(L"GUEST|%u|%d", flags, enabled ? 1 : 0));

    if (enabled) Pass(L"Guest 账户已是启用状态");
    else if (apply)
    {
        DWORD rc = SetGuestEnabled(true, flags);
        if (rc == NERR_Success) Pass(L"已启用 Guest 账户（Linux 匿名访问用的身份）");
        else Fail(Fmt(L"启用 Guest 失败，错误码 %u", rc));
    }
    else Warn(L"Guest 账户被禁用 —— 统信会一直弹要密码");

    bool inDeny = false;
    ULONG lst = 0;
    if (!GuestInDenyList(&inDeny, &lst))
        Warn(Fmt(L"读不到“拒绝从网络访问这台计算机”策略（LSA 状态 0x%08X）", lst));
    else
    {
        if (snap) SnapSet(&snap->lx, Fmt(L"DENY|%d", inDeny ? 1 : 0));
        if (!inDeny) Pass(L"Guest 不在“拒绝从网络访问”名单里");
        else if (apply)
        {
            ULONG sst = 0;
            if (GuestDenySet(false, &sst)) Pass(L"已把 Guest 从“拒绝从网络访问”名单里移除");
            else Fail(Fmt(L"移除 Guest 的网络登录限制失败（LSA 状态 0x%08X）", sst));
        }
        else Warn(L"Guest 被“拒绝从网络访问这台计算机”拦着 —— 这就是弹密码的主因");
    }

    std::vector<std::wstring> shares, paths;
    ListDiskShares(&shares, &paths);
    if (shares.empty())
        Info(L"本机没有用户自建的磁盘共享，只处理了账户与策略");

    for (size_t i = 0; i < shares.size(); i++)
    {
        std::wstring nm = shares[i];
        std::wstring pth = (i < paths.size()) ? paths[i] : L"";

        std::wstring sddl;
        if (snap && GetShareSddl(nm, &sddl)) SnapSet(&snap->lx, L"SHARE|" + nm + L"|" + sddl);

        if (apply)
        {
            DWORD ec = 0;
            if (OpenShareToEveryone(nm, &ec)) Pass(L"共享 [" + nm + L"] 已放行 Everyone（读写）");
            else Fail(Fmt(L"共享 [%s] 权限放行失败，错误码 %u", nm.c_str(), ec));
        }
        else Info(L"共享 [" + nm + L"]（只读模式，不改权限）");

        if (!pth.empty() && pth.size() > 1 && pth[1] == L':')
        {
            if (GetFileAttributesW(pth.c_str()) == INVALID_FILE_ATTRIBUTES)
            {
                Info(L"共享 [" + nm + L"] 指向的目录 " + pth + L" 不存在（陈旧共享），跳过 NTFS");
                continue;
            }
            std::wstring psd;
            if (snap && GetPathSddl(pth, &psd)) SnapSet(&snap->lx, L"ACL|" + pth + L"|" + psd);
            if (apply)
            {
                DWORD pec = OpenPathToEveryone(pth);
                if (pec == ERROR_SUCCESS) Pass(L"目录 " + pth + L" 的 NTFS 权限已加 Everyone（修改）");
                else Warn(Fmt(L"目录 %s 的 NTFS 没改上（错误码 %u，共享权限已放行，多数情况够用）", pth.c_str(), pec));
            }
        }
    }

    DWORD st = 0;
    bool run = false;
    if (SvcQuery(L"LanmanServer", &st, &run) && run) Pass(L"LanmanServer 运行中");
    else Fail(L"LanmanServer 没在运行");
    if (Port445()) Pass(L"445 端口在监听");
    else Fail(L"445 端口没监听");

    Info(L"提示：统信端连接 smb://主机IP/共享名，弹认证框时用户名 guest、密码留空。");
}

// ---------------------------------------------------------------- 回滚
void Engine::StepLanGuestRollback(Snapshot* snap)
{
    if (!snap || snap->lx.empty()) return;

    Info(L"=== 还原统信 / Linux 放行 ===");
    int aclOk = 0, shareOk = 0;

    for (size_t i = 0; i < snap->lx.size(); i++)
    {
        std::wstring line = snap->lx[i];
        std::vector<std::wstring> parts;
        std::wstring cur;
        for (size_t k = 0; k < line.size(); k++)
        {
            if (line[k] == L'|') { parts.push_back(cur); cur.clear(); }
            else cur += line[k];
        }
        parts.push_back(cur);
        if (parts.size() < 2) continue;

        if (parts[0] == L"GUEST" && parts.size() >= 3)
        {
            bool origEnabled = parts[2] == L"1";
            DWORD origFlags = (DWORD)_wtoi(parts[1].c_str());
            if (SetGuestEnabled(origEnabled, origFlags) == NERR_Success)
                Info(origEnabled ? L"Guest 账户保持启用（原本就是启用的）" : L"Guest 账户已恢复为禁用");
            else
                Warn(L"Guest 账户状态没还原成功");
        }
        else if (parts[0] == L"DENY" && parts.size() >= 2)
        {
            if (parts[1] == L"1")
            {
                if (GuestDenySet(true, NULL)) Info(L"已把 Guest 重新放回“拒绝从网络访问”名单");
                else Warn(L"Guest 网络登录限制没还原");
            }
            else Info(L"Guest 原本就不在拒绝名单里，保持不变");
        }
        else if (parts[0] == L"SHARE" && parts.size() >= 3)
        {
            // SDDL 里不会含 |，安全起见把第 3 段之后全部拼回去
            std::wstring sddl = parts[2];
            for (size_t k = 3; k < parts.size(); k++) sddl += L"|" + parts[k];
            if (RestoreShareSddl(parts[1], sddl)) shareOk++;
            else Warn(L"共享 [" + parts[1] + L"] 权限没还原");
        }
        else if (parts[0] == L"ACL" && parts.size() >= 3)
        {
            std::wstring sddl = parts[2];
            for (size_t k = 3; k < parts.size(); k++) sddl += L"|" + parts[k];
            if (RestorePathSddl(parts[1], sddl)) aclOk++;
            else if (GetFileAttributesW(parts[1].c_str()) == INVALID_FILE_ATTRIBUTES)
                Info(L"目录 " + parts[1] + L" 已不存在，无需还原");
            else Warn(L"目录 " + parts[1] + L" 的 ACL 没还原");
        }
    }
    Info(Fmt(L"共享权限还原 %d 项，目录 ACL 还原 %d 项", shareOk, aclOk));
}
