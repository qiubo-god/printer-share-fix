// 打印机共享修复器 —— 原生 Win32 界面（XP ~ 26H2）
#define _WIN32_WINNT 0x0501
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <winsock2.h>
#include <stdio.h>
#include <string>
#include <vector>

#include "pf_core.h"

// ---------------------------------------------------------------- 全局状态
static HWND g_hWnd = NULL;
static HWND g_hTitle = NULL, g_hDesc = NULL, g_hLog = NULL, g_hStatus = NULL;
static HWND g_hFix = NULL, g_hRoll = NULL, g_hLx = NULL, g_hDiag = NULL, g_hOpenLog = NULL;
static HFONT g_fTitle = NULL, g_fBody = NULL, g_fLog = NULL, g_fSmall = NULL;

static Engine* g_engine = NULL;
static HANDLE g_thread = NULL;
static bool g_running = false;
static size_t g_shownLen = 0;
static float g_scale = 1.0f;
static std::wstring g_logPath;
static std::wstring g_exeDir;

#define WM_APP_DONE (WM_APP + 1)
#define ID_TIMER_LOG 1
#define ID_FIX 101
#define ID_ROLL 102
#define ID_DIAG 103
#define ID_OPENLOG 104
#define ID_LX 105

// ---------------------------------------------------------------- DPI
static void EnableDpiAware()
{
    typedef BOOL(WINAPI* SetProcessDPIAwareFn)(VOID);
    HMODULE u = GetModuleHandleW(L"user32.dll");
    if (!u) return;
    SetProcessDPIAwareFn fn = (SetProcessDPIAwareFn)GetProcAddress(u, "SetProcessDPIAware");
    if (fn) fn();
}

static int ScaleDpi()
{
    HDC dc = GetDC(NULL);
    int dpi = dc ? GetDeviceCaps(dc, LOGPIXELSY) : 96;
    if (dc) ReleaseDC(NULL, dc);
    g_scale = dpi / 96.0f;
    if (g_scale < 1.0f) g_scale = 1.0f;
    if (g_scale > 3.0f) g_scale = 3.0f;
    return dpi;
}

static int S(int v) { return (int)(v * g_scale + 0.5f); }

// ---------------------------------------------------------------- 字体
static HFONT MakeFont(const wchar_t* face, int pt, bool bold)
{
    HDC dc = GetDC(NULL);
    int dpi = dc ? GetDeviceCaps(dc, LOGPIXELSY) : 96;
    if (dc) ReleaseDC(NULL, dc);
    LOGFONTW lf;
    ZeroMemory(&lf, sizeof(lf));
    lf.lfHeight = -MulDiv(pt, dpi, 72);
    lf.lfWeight = bold ? FW_BOLD : FW_NORMAL;
    lf.lfCharSet = DEFAULT_CHARSET;
    lf.lfQuality = CLEARTYPE_QUALITY;
    wcsncpy(lf.lfFaceName, face, 31);
    return CreateFontIndirectW(&lf);
}

// ---------------------------------------------------------------- 日志追加
static int LineHeight(HWND h)
{
    HDC dc = GetDC(h);
    if (!dc) return 16;
    TEXTMETRICW tm;
    GetTextMetricsW(dc, &tm);
    ReleaseDC(h, dc);
    return tm.tmHeight > 0 ? tm.tmHeight : 16;
}

static void AppendLogText(const std::wstring& s)
{
    if (!g_hLog) return;

    int firstVisible = (int)SendMessageW(g_hLog, EM_GETFIRSTVISIBLELINE, 0, 0);
    int lineCount = (int)SendMessageW(g_hLog, EM_GETLINECOUNT, 0, 0);

    RECT rc;
    GetClientRect(g_hLog, &rc);
    int visibleLines = rc.bottom / LineHeight(g_hLog) + 1;
    bool atBottom = (firstVisible + visibleLines >= lineCount - 1);

    int len = GetWindowTextLengthW(g_hLog);
    SendMessageW(g_hLog, EM_SETSEL, len, len);
    std::wstring text = s + L"\r\n";
    SendMessageW(g_hLog, EM_REPLACESEL, FALSE, (LPARAM)text.c_str());

    if (atBottom) SendMessageW(g_hLog, EM_SCROLLCARET, 0, 0);
    else SendMessageW(g_hLog, EM_LINESCROLL, 0, firstVisible - (int)SendMessageW(g_hLog, EM_GETFIRSTVISIBLELINE, 0, 0));
}

static void FlushLogs()
{
    std::vector<std::wstring> nl;
    g_log.Snapshot(g_shownLen, nl);
    for (size_t i = 0; i < nl.size(); i++) AppendLogText(nl[i]);
}

// ---------------------------------------------------------------- 布局
static void Layout()
{
    if (!g_hWnd) return;

    RECT rc;
    GetClientRect(g_hWnd, &rc);
    int W = rc.right;

    int pad = S(16);
    int y = S(14);
    int titleH = S(34);

    SetWindowPos(g_hTitle, NULL, pad, y, W - pad * 2, titleH, SWP_NOZORDER);

    y += titleH + S(4);
    int descH = S(52);
    SetWindowPos(g_hDesc, NULL, pad + S(2), y, W - pad * 2, descH, SWP_NOZORDER);

    y += descH + S(12);
    int bh = S(42);
    int x = pad;
    SetWindowPos(g_hFix, NULL, x, y, S(200), bh, SWP_NOZORDER); x += S(200) + S(8);
    SetWindowPos(g_hRoll, NULL, x, y, S(96), bh, SWP_NOZORDER); x += S(96) + S(8);
    SetWindowPos(g_hLx, NULL, x, y, S(196), bh, SWP_NOZORDER); x += S(196) + S(8);
    SetWindowPos(g_hDiag, NULL, x, y, S(128), bh, SWP_NOZORDER); x += S(128) + S(8);
    SetWindowPos(g_hOpenLog, NULL, x, y, S(128), bh, SWP_NOZORDER);

    y += bh + S(12);
    int statusH = S(22);
    int logH = rc.bottom - y - statusH - S(10) - pad;
    if (logH < S(120)) logH = S(120);
    SetWindowPos(g_hLog, NULL, pad, y, W - pad * 2, logH, SWP_NOZORDER);
    SetWindowPos(g_hStatus, NULL, pad + S(2), y + logH + S(4), W - pad * 2, statusH, SWP_NOZORDER);
}

// ---------------------------------------------------------------- 运行任务
// 仅测试用：-fakeos 5.1 / 6.1 让引擎按指定系统版本走分支，便于在真机上验证
// XP / Win7 专属代码路径。正常使用不带该参数，行为完全不变。
static int g_fakeMajor = -1, g_fakeMinor = 0;

static void ApplyFakeOs(OsInfo& o)
{
    if (g_fakeMajor <= 0) return;
    o.major = g_fakeMajor;
    o.minor = g_fakeMinor;
    o.build = (g_fakeMajor < 6) ? 2600 : (g_fakeMinor == 1 ? 7601 : 6002);
    o.platformId = 2;
    o.xp = (g_fakeMajor < 6);
    o.win7 = (g_fakeMajor == 6 && o.minor == 1);
    o.win8plus = (g_fakeMajor >= 6 && !o.win7);
    o.win10 = false;
    o.win11 = false;
    o.win11New = false;
    wcsncpy(o.sp, (g_fakeMajor < 6) ? L"Service Pack 3（模拟）" : L"（模拟）", 127);
    o.name = (g_fakeMajor < 6) ? L"Windows XP（模拟）"
           : (o.win7 ? L"Windows 7（模拟）" : L"Windows（模拟）");
}

static std::wstring GrabArgAfter(const std::wstring& cmd, const wchar_t* key)
{
    size_t mp = cmd.find(key);
    if (mp == std::wstring::npos) return L"";
    size_t s = cmd.find_first_not_of(L" \t\"", mp + wcslen(key));
    if (s == std::wstring::npos) return L"";
    size_t e = cmd.find_first_of(L" \t\"", s);
    return cmd.substr(s, e == std::wstring::npos ? std::wstring::npos : e - s);
}

static DWORD WINAPI WorkProc(LPVOID)
{
    g_engine->Run();
    PostMessageW(g_hWnd, WM_APP_DONE, 0, 0);
    return 0;
}

static void RunTask(int mode, const std::wstring& label)
{
    if (g_running) return;

    g_engine->mode = mode;
    g_running = true;

    EnableWindow(g_hFix, FALSE);
    EnableWindow(g_hRoll, FALSE);
    EnableWindow(g_hLx, FALSE);
    EnableWindow(g_hDiag, FALSE);
    SetWindowTextW(g_hStatus, (L"正在执行 " + label + L" ……").c_str());

    g_thread = CreateThread(NULL, 0, WorkProc, NULL, 0, NULL);
}

// ---------------------------------------------------------------- 窗口过程
static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        g_hTitle = CreateWindowW(L"STATIC", L"打印机共享 一键修复",
                      WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hWnd, NULL, NULL, NULL);

        g_hDesc = CreateWindowW(L"STATIC",
                      L"每台电脑都跑一遍即可，不分主机和客户端。本软件不自动共享打印机，也不会去连别人。\r\n"
                      L"服务与认证 → 注册表策略 → 防火墙 → SMB1 → 只读检查打印机 → 自动校验",
                      WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hWnd, NULL, NULL, NULL);

        g_hFix = CreateWindowW(L"BUTTON", L"一键修复（含校验）",
                      WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON, 0, 0, 10, 10, hWnd, (HMENU)ID_FIX, NULL, NULL);
        g_hRoll = CreateWindowW(L"BUTTON", L"回滚",
                      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 10, 10, hWnd, (HMENU)ID_ROLL, NULL, NULL);
        g_hLx = CreateWindowW(L"BUTTON", L"放行统信/Linux",
                      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 10, 10, hWnd, (HMENU)ID_LX, NULL, NULL);
        g_hDiag = CreateWindowW(L"BUTTON", L"只看诊断",
                      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 10, 10, hWnd, (HMENU)ID_DIAG, NULL, NULL);
        g_hOpenLog = CreateWindowW(L"BUTTON", L"打开日志",
                      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 0, 0, 10, 10, hWnd, (HMENU)ID_OPENLOG, NULL, NULL);

        g_hStatus = CreateWindowW(L"STATIC", L"就绪",
                      WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hWnd, NULL, NULL, NULL);

        g_hLog = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
                      WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
                      0, 0, 10, 10, hWnd, NULL, NULL, NULL);

        // XP 没有微软雅黑，硬写字体名会掉到默认字体、中文发虚
        OsInfo sys = DetectOs();
        ApplyFakeOs(sys);
        const wchar_t* uiFace = (sys.major < 6) ? L"SimSun" : L"Microsoft YaHei UI";
        g_fTitle = MakeFont(uiFace, 17, true);
        g_fBody = MakeFont(uiFace, 10, false);
        g_fSmall = MakeFont(uiFace, 9, false);
        g_fLog = MakeFont(L"Courier New", 9, false);

        SendMessageW(g_hTitle, WM_SETFONT, (WPARAM)g_fTitle, TRUE);
        SendMessageW(g_hDesc, WM_SETFONT, (WPARAM)g_fBody, TRUE);
        SendMessageW(g_hFix, WM_SETFONT, (WPARAM)g_fBody, TRUE);
        SendMessageW(g_hRoll, WM_SETFONT, (WPARAM)g_fBody, TRUE);
        SendMessageW(g_hLx, WM_SETFONT, (WPARAM)g_fBody, TRUE);
        SendMessageW(g_hDiag, WM_SETFONT, (WPARAM)g_fBody, TRUE);
        SendMessageW(g_hOpenLog, WM_SETFONT, (WPARAM)g_fBody, TRUE);
        SendMessageW(g_hStatus, WM_SETFONT, (WPARAM)g_fSmall, TRUE);
        SendMessageW(g_hLog, WM_SETFONT, (WPARAM)g_fLog, TRUE);

        Layout();
        SetTimer(hWnd, ID_TIMER_LOG, 150, NULL);
        return 0;
    }

    case WM_SIZE:
        Layout();
        return 0;

    case WM_TIMER:
        if (wp == ID_TIMER_LOG) FlushLogs();
        return 0;

    case WM_CTLCOLORSTATIC:
    {
        HDC dc = (HDC)wp;
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
    }

    case WM_APP_DONE:
        g_running = false;
        if (g_thread) { CloseHandle(g_thread); g_thread = NULL; }
        FlushLogs();
        EnableWindow(g_hFix, TRUE);
        EnableWindow(g_hRoll, TRUE);
        EnableWindow(g_hLx, TRUE);
        EnableWindow(g_hDiag, TRUE);

        if (g_engine->mode == 1)
            SetWindowTextW(g_hStatus, g_engine->FailCount() == 0 ? L"修复完成，详见下方日志" : L"修复完成，但有失败项");
        else if (g_engine->mode == 2)
            SetWindowTextW(g_hStatus, L"回滚完成，建议重启");
        else if (g_engine->mode == 5)
            SetWindowTextW(g_hStatus, g_engine->FailCount() == 0 ? L"已放行，去统信端试连" : L"放行完成，但有失败项");
        else
            SetWindowTextW(g_hStatus, L"完成");
        return 0;

    case WM_COMMAND:
        switch (LOWORD(wp))
        {
        case ID_FIX:
            AppendLogText(L"");
            RunTask(1, L"一键修复");
            return 0;
        case ID_ROLL:
            RunTask(2, L"回滚");
            return 0;
        case ID_DIAG:
            RunTask(0, L"诊断");
            return 0;
        case ID_LX:
            RunTask(5, L"放行统信/Linux");
            return 0;
        case ID_OPENLOG:
            if (!g_logPath.empty()) ShellExecuteW(NULL, L"open", g_logPath.c_str(), NULL, NULL, SW_SHOW);
            return 0;
        }
        return 0;

    case WM_CLOSE:
        if (g_running)
        {
            if (MessageBoxW(hWnd, L"任务还在执行，强行退出可能留下没改完的状态。确定退出？",
                            L"确认", MB_YESNO | MB_ICONWARNING) != IDYES)
                return 0;
        }
        DestroyWindow(hWnd);
        return 0;

    case WM_DESTROY:
        KillTimer(hWnd, ID_TIMER_LOG);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wp, lp);
}

// ---------------------------------------------------------------- 命令行模式
static int RunConsoleMode(const std::wstring& mode)
{
    Engine eng;
    eng.exeDir = g_exeDir;
    eng.os = DetectOs();
    ApplyFakeOs(eng.os);

    if (mode == L"fix") eng.mode = 1;
    else if (mode == L"rollback") eng.mode = 2;
    else if (mode == L"diagnose") eng.mode = 0;
    else if (mode == L"verify") eng.mode = 3;
    else if (mode == L"scan") eng.mode = 4;
    else if (mode == L"lx" || mode == L"linux") eng.mode = 5;
    else eng.mode = 0;

    eng.Run();

    std::vector<std::wstring> all;
    size_t idx = 0;
    g_log.Snapshot(idx, all);

    std::wstring summary;
    for (size_t i = 0; i < all.size(); i++)
        if (all[i].find(L"[FAIL]") != std::wstring::npos) summary += all[i] + L"\r\n";
    if (summary.empty()) summary = L"没有失败项。";

    bool quiet = GetCommandLineW() && wcsstr(GetCommandLineW(), L"-quiet") != NULL;
    if (!quiet)
        MessageBoxW(NULL, (L"日志已写入：\r\n" + g_logPath + L"\r\n\r\n" + summary).c_str(),
                    L"打印机共享修复器", MB_OK | MB_ICONINFORMATION);
    return eng.FailCount() == 0 ? 0 : 1;
}


// ---------------------------------------------------------------- 自截图（仅调试用）
static bool SaveWindowBmp(HWND h, const std::wstring& file)
{
    RECT rc;
    GetWindowRect(h, &rc);
    int w = rc.right - rc.left, ht = rc.bottom - rc.top;
    if (w <= 0 || ht <= 0) return false;

    HDC hScreen = GetWindowDC(h);
    HDC hMem = CreateCompatibleDC(hScreen);
    HBITMAP hBmp = CreateCompatibleBitmap(hScreen, w, ht);
    HGDIOBJ old = SelectObject(hMem, hBmp);

    bool ok = PrintWindow(h, hMem, 2) != FALSE;
    if (!ok) ok = SendMessageW(h, WM_PRINT, (WPARAM)hMem,
                               PRF_CHILDREN | PRF_CLIENT | PRF_NONCLIENT | PRF_ERASEBKGND) != 0;

    BITMAPINFO bi;
    ZeroMemory(&bi, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -ht;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    DWORD pixBytes = (DWORD)w * ht * 4;
    std::vector<BYTE> pix(pixBytes);
    GetDIBits(hMem, hBmp, 0, ht, pix.data(), &bi, DIB_RGB_COLORS);

    BITMAPFILEHEADER fh;
    ZeroMemory(&fh, sizeof(fh));
    fh.bfType = 0x4D42;
    fh.bfOffBits = sizeof(BITMAPFILEHEADER) + sizeof(BITMAPINFOHEADER);
    fh.bfSize = fh.bfOffBits + pixBytes;

    HANDLE f = CreateFileW(file.c_str(), GENERIC_WRITE, 0, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE)
    {
        DWORD wr = 0;
        BITMAPINFOHEADER ih = bi.bmiHeader;
        WriteFile(f, &fh, sizeof(fh), &wr, NULL);
        WriteFile(f, &ih, sizeof(ih), &wr, NULL);
        WriteFile(f, pix.data(), pixBytes, &wr, NULL);
        CloseHandle(f);
    }
    else ok = false;

    SelectObject(hMem, old);
    DeleteObject(hBmp);
    DeleteDC(hMem);
    ReleaseDC(h, hScreen);
    return ok;
}

// ---------------------------------------------------------------- 入口
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    EnableDpiAware();
    ScaleDpi();

    // exe 目录
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(NULL, path, MAX_PATH);
    g_exeDir = path;
    size_t p = g_exeDir.find_last_of(L'\\');
    if (p != std::wstring::npos) g_exeDir = g_exeDir.substr(0, p + 1);

    // 日志目录
    std::wstring logDir = g_exeDir + L"log";
    CreateDirectoryW(logDir.c_str(), NULL);

    SYSTEMTIME st;
    GetLocalTime(&st);
    g_logPath = logDir + Fmt(L"\\exe_%04d%02d%02d_%02d%02d%02d.log",
                             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    g_log.Init(g_logPath);

    g_log.Add(L"打印机共享一键修复（原生版）");

    std::wstring fake = GrabArgAfter(GetCommandLineW(), L"-fakeos");
    if (!fake.empty())
    {
        size_t dot = fake.find(L'.');
        if (dot != std::wstring::npos)
        {
            g_fakeMajor = _wtoi(fake.c_str());
            g_fakeMinor = _wtoi(fake.c_str() + dot + 1);
        }
    }

    OsInfo os = DetectOs();
    ApplyFakeOs(os);
    g_log.Add(Fmt(L"系统 %s  build %d  管理员=%s", os.name.c_str(), os.build,
                  IsAdmin() ? L"是" : L"否"));

    // 命令行
    std::wstring cmd = GetCommandLineW();
    std::wstring mode;
    size_t mp = cmd.find(L"-mode");
    if (mp != std::wstring::npos)
    {
        size_t s = cmd.find_first_not_of(L" \t\"", mp + 5);
        if (s != std::wstring::npos)
        {
            size_t e = cmd.find_first_of(L" \t\"", s);
            mode = cmd.substr(s, e == std::wstring::npos ? std::wstring::npos : e - s);
        }
    }

    g_engine = new Engine();
    g_engine->exeDir = g_exeDir;
    g_engine->os = os;

    if (!mode.empty())
    {
        int rc = RunConsoleMode(mode);
        delete g_engine;
        return rc;
    }

    // 界面
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    wc.lpszClassName = L"PrinterShareFixWnd";
    {
        HINSTANCE hi = GetModuleHandleW(NULL);
        wc.hIcon = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(101), IMAGE_ICON,
                                     GetSystemMetrics(SM_CXICON),
                                     GetSystemMetrics(SM_CYICON), 0);
        wc.hIconSm = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(101), IMAGE_ICON,
                                       GetSystemMetrics(SM_CXSMICON),
                                       GetSystemMetrics(SM_CYSMICON), 0);
        if (!wc.hIcon) wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
        if (!wc.hIconSm) wc.hIconSm = LoadIcon(NULL, IDI_APPLICATION);
    }
    RegisterClassExW(&wc);

    int w = S(940), h = S(560);
    RECT wa;
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    int maxW = (wa.right - wa.left) - S(40);
    int maxH = (wa.bottom - wa.top) - S(60);
    if (w > maxW) w = maxW;
    if (h > maxH) h = maxH;
    int x = wa.left + ((wa.right - wa.left) - w) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - h) / 2;

    g_hWnd = CreateWindowExW(WS_EX_APPWINDOW, L"PrinterShareFixWnd",
                             L"打印机共享 一键修复  v3.3",
                             WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                             x, y, w, h, NULL, NULL, hInst, NULL);
    if (!g_hWnd)
    {
        delete g_engine;
        return 1;
    }

    ShowWindow(g_hWnd, SW_SHOW);
    UpdateWindow(g_hWnd);

    // -shot <文件>：延迟自截图，用于界面核对
    size_t sp = cmd.find(L"-shot");
    if (sp != std::wstring::npos)
    {
        size_t s0 = cmd.find_first_not_of(L" \t\"", sp + 5);
        std::wstring shotPath;
        if (s0 != std::wstring::npos)
        {
            size_t e0 = cmd.find_first_of(L"\"", s0);
            shotPath = (e0 == std::wstring::npos) ? cmd.substr(s0) : cmd.substr(s0, e0 - s0);
            while (!shotPath.empty() && (shotPath.back() == L' ' || shotPath.back() == L'\t'))
                shotPath.pop_back();
        }
        if (!shotPath.empty())
        {
            DWORD t0 = GetTickCount();
            MSG m;
            while (GetTickCount() - t0 < 1500)
            {
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE))
                {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
                Sleep(20);
            }
            SaveWindowBmp(g_hWnd, shotPath);
            delete g_engine;
            return 0;
        }
    }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0))
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    delete g_engine;
    return 0;
}
