#pragma once
#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <string>
#include <vector>

struct OsInfo
{
    int major, minor, build;
    DWORD platformId;
    wchar_t sp[128];
    bool xp, win7, win8plus, win10, win11, win11New;
    std::wstring name;
};

struct Logger
{
    CRITICAL_SECTION cs;
    std::vector<std::wstring> lines;
    std::wstring file;

    void Init(const std::wstring& path);
    void Add(const std::wstring& s);
    void AddRaw(const std::wstring& s);
    void Snapshot(size_t& idx, std::vector<std::wstring>& out);
    size_t Count();
};

extern Logger g_log;

std::string WideToUtf8(const std::wstring& w);
std::wstring Utf8ToWide(const std::string& s);
std::wstring AnsiToWide(const std::string& s);
std::wstring Fmt(const wchar_t* fmt, ...);
int RunCmd(const std::wstring& cmdline, std::wstring* out, DWORD timeoutMs);

OsInfo DetectOs();
bool IsAdmin();

// 注册表动作（type: 0=DWORD 1=SZ）
struct RegAction
{
    const wchar_t* path;
    const wchar_t* name;
    int type;
    DWORD dw;
    int minMajor;
    int minBuild;
    const wchar_t* note;
};

struct SvcAction
{
    const wchar_t* name;
    int minMajor;
    const wchar_t* note;
};

extern const RegAction REG_ACTIONS[];
extern const int REG_ACTION_COUNT;
extern const SvcAction SVC_ACTIONS[];
extern const int SVC_ACTION_COUNT;

// 注册表 / 服务底层操作
bool RegWriteDword(HKEY root, const std::wstring& path, const wchar_t* name, DWORD v);
bool RegReadValue(HKEY root, const std::wstring& path, const wchar_t* name,
                  DWORD* type, std::vector<BYTE>* data, bool* exists);
bool SvcSetAuto(const wchar_t* name, bool start);
bool SvcQuery(const wchar_t* name, DWORD* startType, bool* running);
bool SvcSetStartType(const wchar_t* name, DWORD startType, bool start);

// 回滚快照
struct SnapEntry
{
    std::wstring path, name;
    DWORD type;
    bool exists;
    std::wstring value;
};

struct Snapshot
{
    std::vector<SnapEntry> regs;
    std::vector<std::wstring> svcs;
    std::vector<std::wstring> fw;
    std::vector<std::wstring> printers;      // name|原共享名（空表示原本未共享）
    std::vector<std::wstring> lx;            // Linux/统信放行的原状态（GUEST| / SHARE| / ACL|）
    std::wstring FilePath;

    bool Load();
    void Save();
};

// 主机共享信息（扫描结果）
struct HostShare
{
    std::wstring host;
    std::wstring share;
    bool printQueue;
};

// 引擎：一次任务 = 一种模式
class Engine
{
public:
    Engine();
    ~Engine();

    int mode;                  // 0 诊断 1 修复 2 回滚 3 校验 4 扫描 5 放行Linux
    std::wstring exeDir;
    OsInfo os;

    void Run();

    int FailCount() const { return failCount; }
    int PassCount() const { return passCount; }

    // 供界面显示扫描结果
    std::vector<HostShare> foundPrinters;

private:
    void DoDiagnose();
    void DoFix();
    void DoRollback();
    void DoVerify();
    void DoScan();
    void DoLanGuest();

    void StepServices(bool apply, Snapshot* snap);
    void StepRegistry(bool apply, Snapshot* snap);
    void StepFirewall(bool apply, Snapshot* snap);
    void StepSmb1(bool apply);
    void StepPrinters(bool apply, Snapshot* snap);
    void SnapshotPrinters(Snapshot* snap);   // 在任何改动之前抓打印机原始共享状态
    void StepScanConnect(bool apply);
    void StepSpoolerRestart();
    void StepLanGuest(bool apply, Snapshot* snap);   // 放行统信/Linux 匿名访问
    void StepLanGuestRollback(Snapshot* snap);

    int passCount, failCount, warnCount, skipCount;
    void Pass(const std::wstring& s);
    void Fail(const std::wstring& s);
    void Warn(const std::wstring& s);
    void Skip(const std::wstring& s);
    void Info(const std::wstring& s);
};
