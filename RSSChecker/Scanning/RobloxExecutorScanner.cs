using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using RSSChecker.Models;

namespace RSSChecker.Scanning;

public sealed class RobloxExecutorScanner(bool full, IReadOnlyList<string>? exclusions = null) : IScanner
{
    public string Name => "Roblox executors";

    sealed record SignalHit(
        ExecutorProfile? Profile,
        string ObjectName,
        string PathOrKey,
        string SignalCategory,
        string Description,
        int Weight,
        string Sha256 = "",
        DateTimeOffset? ObservedAt = null,
        string? ExeKey = null);

    public async Task ScanAsync(ScanContext c, CancellationToken ct)
    {
        var hits = new List<SignalHit>();
        void AddHit(SignalHit h) { lock (hits) hits.Add(h); }

        // 1. File System & Executor Structure (workspace, autoexec, scripts, bin)
        await ScanFileSystemAsync(c, AddHit, ct);

        // 2. Running Processes (name, window title, path, signature, parent)
        ScanProcesses(c, AddHit, ct);

        // 3. Loaded Modules (DLL) inside RobloxPlayerBeta.exe
        ScanRobloxLoadedModules(c, AddHit, ct);

        // 4. Execution Traces: Prefetch, BAM/DAM, UserAssist (ROT13), Recent, JumpLists
        ScanPrefetch(c, AddHit, ct);
        ScanBamDam(c, AddHit, ct);
        ScanUserAssist(c, AddHit, ct);
        ScanRecentAndJumpLists(c, AddHit, ct);

        // 5. Registry: Uninstall, Run/RunOnce, Services, Executor keys
        ScanRegistry(c, AddHit, ct);

        // 6. Network & Kernel Drivers/Services
        ScanNetworkAndDrivers(c, AddHit, ct);

        // Correlate & apply Common-Word Guard (>= 2 independent signals for Wave/Volt/Velocity/Cosmic/Madium/real)
        var byProfile = hits
            .Where(h => h.Profile != null)
            .GroupBy(h => h.Profile!.Id);

        foreach (var group in byProfile)
        {
            var profile = group.First().Profile!;
            var distinctCategories = group
                .Select(g => g.SignalCategory)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            // Anti-false-positive guard for common/short words
            if (profile.IsCommonWord && distinctCategories < 2)
                continue;

            foreach (var h in group)
            {
                c.ReportEvidence(
                    name: h.ObjectName,
                    path: h.PathOrKey,
                    category: $"Roblox Executor · {profile.Name}",
                    evidence: new EvidenceItem
                    {
                        SourceType = h.SignalCategory,
                        Description = h.Description,
                        PathOrKey = h.PathOrKey,
                        ScoreContribution = h.Weight,
                        ObservedAt = h.ObservedAt
                    },
                    sha256: h.Sha256,
                    detectedTool: profile.Name,
                    exeKeyForCorrelation: h.ExeKey);
            }
        }

        // Report generic/renamed executor binaries (detected via Roblox API strings, DLL injection, or workspace+autoexec structure)
        foreach (var h in hits.Where(x => x.Profile == null))
        {
            c.ReportEvidence(
                name: h.ObjectName,
                path: h.PathOrKey,
                category: "Roblox Executor (поведенческий/структурный)",
                evidence: new EvidenceItem
                {
                    SourceType = h.SignalCategory,
                    Description = h.Description,
                    PathOrKey = h.PathOrKey,
                    ScoreContribution = h.Weight,
                    ObservedAt = h.ObservedAt
                },
                sha256: h.Sha256,
                exeKeyForCorrelation: h.ExeKey);
        }
    }

    async Task ScanFileSystemAsync(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string u = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        foreach (var p in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Path.Combine(u, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Path.GetTempPath()
        })
        {
            if (Directory.Exists(p)) roots.Add(p);
        }

        int maxDepth = full ? 4 : 2;
        var binaryCandidates = new List<string>(256);

        foreach (var root in roots)
        {
            ct.ThrowIfCancellationRequested();
            var stack = new Stack<(string Dir, int Depth)>();
            stack.Push((root, 0));

            while (stack.Count > 0)
            {
                ct.ThrowIfCancellationRequested();
                var (dir, depth) = stack.Pop();
                if (IsExcluded(dir)) continue;

                try
                {
                    var subDirs = Directory.EnumerateDirectories(dir).ToList();

                    // Check for executor workspace cluster (workspace + autoexec + scripts + bin)
                    var subNames = subDirs.Select(Path.GetFileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
                    int structHits = RobloxExecutorCatalog.ExecutorStructureFolders.Count(f => subNames.Contains(f));
                    if (structHits >= 2 && !dir.Contains(@"\Roblox\", StringComparison.OrdinalIgnoreCase))
                    {
                        c.Checked();
                        var matchedProfile = MatchProfile(Path.GetFileName(dir));
                        addHit(new SignalHit(
                            matchedProfile,
                            Path.GetFileName(dir),
                            dir,
                            "Структура папок экзекьютора",
                            $"Обнаружена характерная структура ({string.Join(", ", RobloxExecutorCatalog.ExecutorStructureFolders.Where(subNames.Contains))}).",
                            structHits >= 3 ? 45 : 30,
                            ObservedAt: Directory.GetLastWriteTimeUtc(dir)));
                    }

                    if (depth < maxDepth)
                    {
                        foreach (var sub in subDirs)
                        {
                            string subName = Path.GetFileName(sub);
                            if (subName.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                                subName.Equals("Packages", StringComparison.OrdinalIgnoreCase) ||
                                subName.Equals("Google", StringComparison.OrdinalIgnoreCase))
                                continue;

                            try
                            {
                                var attr = File.GetAttributes(sub);
                                if ((attr & FileAttributes.ReparsePoint) == 0 && !IsExcluded(sub))
                                    stack.Push((sub, depth + 1));

                                var prof = MatchProfileByFolder(subName);
                                if (prof != null)
                                {
                                    c.Checked();
                                    addHit(new SignalHit(
                                        prof,
                                        subName,
                                        sub,
                                        "Папка экзекьютора",
                                        $"Папка совпадает с профилем «{prof.Name}».",
                                        25,
                                        ObservedAt: Directory.GetLastWriteTimeUtc(sub)));
                                }
                            }
                            catch { }
                        }
                    }

                    foreach (var f in Directory.EnumerateFiles(dir))
                    {
                        string ext = Path.GetExtension(f);
                        if (!IsTargetExtension(ext)) continue;

                        string fileName = Path.GetFileName(f);
                        var prof = MatchProfileByFile(fileName);
                        if (prof != null)
                        {
                            var trust = TrustEvaluator.Verify(f);
                            if (!trust.IsTrustedPublisher)
                            {
                                c.Checked();
                                addHit(new SignalHit(
                                    prof,
                                    fileName,
                                    f,
                                    "Файл на диске",
                                    $"Имя файла совпадает с профилем «{prof.Name}».",
                                    prof.IsCommonWord ? 20 : 38,
                                    ObservedAt: File.GetLastWriteTimeUtc(f),
                                    ExeKey: ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ? fileName : null));
                            }
                        }

                        if ((ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                             ext.Equals(".dll", StringComparison.OrdinalIgnoreCase)) &&
                            binaryCandidates.Count < (full ? 2000 : 600))
                        {
                            binaryCandidates.Add(f);
                        }
                    }
                }
                catch (UnauthorizedAccessException) { }
                catch (IOException) { }
            }
        }

        // Scan unsigned binaries for SHA-256 & Roblox Executor API strings (detects renamed executors!)
        var opts = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount),
            CancellationToken = ct
        };

        await Parallel.ForEachAsync(binaryCandidates, opts, async (f, token) =>
        {
            try
            {
                var info = new FileInfo(f);
                if (!info.Exists || info.Length < 4096 || info.Length > 35_000_000)
                    return;

                var trust = TrustEvaluator.Verify(f);
                if (trust.IsTrustedPublisher) return;

                c.Checked();

                // Check known SHA-256 if any profile has hashes populated
                bool anyHashes = RobloxExecutorCatalog.Profiles.Any(p => p.KnownSha256.Length > 0);
                string hash = "";
                if (anyHashes)
                {
                    hash = await FileAnalysis.ComputeHashAsync(f, token);
                    var hashProf = RobloxExecutorCatalog.Profiles
                        .FirstOrDefault(p => p.KnownSha256.Any(h => h.Equals(hash, StringComparison.OrdinalIgnoreCase)));
                    if (hashProf != null)
                    {
                        addHit(new SignalHit(
                            hashProf,
                            info.Name,
                            f,
                            "SHA-256 билд экзекьютора",
                            $"Точное совпадение SHA-256 известного билда «{hashProf.Name}».",
                            85,
                            Sha256: hash,
                            ObservedAt: info.LastWriteTimeUtc,
                            ExeKey: info.Name));
                        return;
                    }
                }

                // Read up to 256 KB to detect renamed executor API strings (loadstring, getgenv, identifyexecutor...)
                int len = (int)Math.Min(262_144, info.Length);
                byte[] buf = new byte[len];
                using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 16384, useAsync: true))
                {
                    int read = await fs.ReadAsync(buf.AsMemory(0, len), token);
                    string ascii = Encoding.ASCII.GetString(buf, 0, read);

                    var apiHits = RobloxExecutorCatalog.ExecutorApiStrings
                        .Where(api => ascii.Contains(api, StringComparison.Ordinal))
                        .Distinct()
                        .ToArray();

                    if (apiHits.Length >= 3)
                    {
                        if (string.IsNullOrEmpty(hash))
                            hash = await FileAnalysis.ComputeHashAsync(f, token);

                        var matchedProf = RobloxExecutorCatalog.Profiles
                            .FirstOrDefault(p => !p.IsCommonWord &&
                                                 p.Aliases.Any(a => ascii.Contains(a, StringComparison.OrdinalIgnoreCase)));

                        addHit(new SignalHit(
                            matchedProf,
                            info.Name,
                            f,
                            "Сигнатуры Luau API в бинарнике",
                            $"В неподписанном файле найдены API-строки экзекьютора: {string.Join(", ", apiHits.Take(5))}.",
                            apiHits.Length >= 5 ? 60 : 40,
                            Sha256: hash,
                            ObservedAt: info.LastWriteTimeUtc,
                            ExeKey: info.Name));
                    }
                }
            }
            catch { }
        });
    }

    void ScanProcesses(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        foreach (var p in Process.GetProcesses())
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using (p)
                {
                    string procName = p.ProcessName;
                    string title = "";
                    try { title = p.MainWindowTitle ?? ""; } catch { }

                    string path = "";
                    try { path = p.MainModule?.FileName ?? ""; } catch { }

                    c.Checked();

                    var prof = MatchProfileByProcess(procName, title);
                    if (prof == null) continue;

                    if (!string.IsNullOrWhiteSpace(path) && File.Exists(path))
                    {
                        var trust = TrustEvaluator.Verify(path);
                        if (trust.IsTrustedPublisher) continue;
                    }

                    string parentName = GetParentProcessName(p.Handle);
                    addHit(new SignalHit(
                        prof,
                        string.IsNullOrWhiteSpace(path) ? $"{procName}.exe" : Path.GetFileName(path),
                        string.IsNullOrWhiteSpace(path) ? procName : path,
                        "Активный процесс",
                        $"Процесс PID {p.Id} (окно: «{title}», родитель: {parentName}) совпадает с «{prof.Name}».",
                        45,
                        ObservedAt: DateTimeOffset.Now,
                        ExeKey: $"{procName}.exe"));
                }
            }
            catch { }
        }
    }

    void ScanRobloxLoadedModules(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        foreach (var p in Process.GetProcessesByName("RobloxPlayerBeta"))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using (p)
                {
                    string robloxDir = Path.GetDirectoryName(p.MainModule?.FileName ?? "") ?? "";
                    foreach (ProcessModule mod in p.Modules)
                    {
                        ct.ThrowIfCancellationRequested();
                        c.Checked();
                        string modPath = mod.FileName ?? "";
                        if (string.IsNullOrWhiteSpace(modPath)) continue;

                        bool outsideRoblox = !string.IsNullOrWhiteSpace(robloxDir) &&
                                             !modPath.StartsWith(robloxDir, StringComparison.OrdinalIgnoreCase) &&
                                             !modPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);

                        if (!outsideRoblox) continue;

                        var trust = TrustEvaluator.Verify(modPath);
                        if (trust.IsTrustedPublisher) continue;

                        var prof = MatchProfileByFile(Path.GetFileName(modPath));
                        addHit(new SignalHit(
                            prof,
                            Path.GetFileName(modPath),
                            modPath,
                            "Внедрённый модуль в RobloxPlayerBeta.exe",
                            $"Неподписанная DLL вне папки Roblox загружена в процесс игры (PID {p.Id}).",
                            65,
                            ObservedAt: DateTimeOffset.Now,
                            ExeKey: Path.GetFileName(modPath)));
                    }
                }
            }
            catch { }
        }
    }

    void ScanPrefetch(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        try
        {
            if (!Directory.Exists(dir)) return;
            foreach (var f in Directory.EnumerateFiles(dir, "*.pf").Take(2000))
            {
                ct.ThrowIfCancellationRequested();
                c.Checked();
                string name = Path.GetFileName(f);
                int dash = name.LastIndexOf('-');
                string exe = dash > 0 ? name[..dash] : Path.GetFileNameWithoutExtension(name);

                var prof = MatchProfileByFile(exe);
                if (prof == null) continue;

                addHit(new SignalHit(
                    prof,
                    exe,
                    f,
                    "След запуска (Prefetch)",
                    $"В Prefetch зафиксирован запуск «{prof.Name}» ({name}).",
                    30,
                    ObservedAt: File.GetLastWriteTimeUtc(f),
                    ExeKey: exe));
            }
        }
        catch { }
    }

    void ScanBamDam(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        foreach (var sub in new[]
        {
            @"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings",
            @"SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"
        })
        {
            try
            {
                using var root = Registry.LocalMachine.OpenSubKey(sub);
                if (root == null) continue;

                foreach (var sid in root.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    using var userKey = root.OpenSubKey(sid);
                    if (userKey == null) continue;

                    foreach (var val in userKey.GetValueNames())
                    {
                        c.Checked();
                        var prof = MatchProfileByFile(Path.GetFileName(val));
                        if (prof == null) continue;

                        addHit(new SignalHit(
                            prof,
                            Path.GetFileName(val),
                            val,
                            "След запуска (BAM/DAM)",
                            $"В службе BAM/DAM зафиксирован запуск «{prof.Name}».",
                            32,
                            ExeKey: Path.GetFileName(val)));
                    }
                }
            }
            catch { }
        }
    }

    void ScanUserAssist(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        try
        {
            using var ua = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist");
            if (ua == null) return;

            foreach (var guid in ua.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                using var countKey = ua.OpenSubKey($@"{guid}\Count");
                if (countKey == null) continue;

                foreach (var encoded in countKey.GetValueNames())
                {
                    c.Checked();
                    string decoded = Rot13(encoded);
                    var prof = MatchProfileByFile(Path.GetFileName(decoded));
                    if (prof == null) continue;

                    addHit(new SignalHit(
                        prof,
                        Path.GetFileName(decoded),
                        decoded,
                        "След запуска (UserAssist)",
                        $"В UserAssist зафиксирован запуск «{prof.Name}».",
                        28,
                        ExeKey: Path.GetFileName(decoded)));
                }
            }
        }
        catch { }
    }

    void ScanRecentAndJumpLists(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        string recentDir = Environment.GetFolderPath(Environment.SpecialFolder.Recent);
        try
        {
            if (Directory.Exists(recentDir))
            {
                foreach (var f in Directory.EnumerateFiles(recentDir, "*.lnk").Take(800))
                {
                    ct.ThrowIfCancellationRequested();
                    c.Checked();
                    string name = Path.GetFileNameWithoutExtension(f);
                    var prof = MatchProfileByFile(name);
                    if (prof == null) continue;

                    addHit(new SignalHit(
                        prof,
                        name,
                        f,
                        "Недавние файлы (Recent)",
                        $"В Recent найден ярлык для «{prof.Name}».",
                        18,
                        ObservedAt: File.GetLastWriteTimeUtc(f)));
                }
            }
        }
        catch { }
    }

    void ScanRegistry(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        foreach (var prof in RobloxExecutorCatalog.Profiles)
        {
            foreach (var sub in prof.RegistryKeyHints)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var k = Registry.CurrentUser.OpenSubKey(sub);
                    if (k != null)
                    {
                        c.Checked();
                        addHit(new SignalHit(
                            prof,
                            prof.Name,
                            $@"HKCU\{sub}",
                            "Ключ реестра экзекьютора",
                            $"Найден ключ реестра профиля «{prof.Name}».",
                            30));
                    }
                }
                catch { }
            }
        }

        // Uninstall keys
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            try
            {
                using var uninst = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Uninstall");
                if (uninst == null) continue;

                foreach (var sub in uninst.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    c.Checked();
                    using var appKey = uninst.OpenSubKey(sub);
                    string display = appKey?.GetValue("DisplayName")?.ToString() ?? sub;
                    var prof = MatchProfile(display);
                    if (prof == null) continue;

                    addHit(new SignalHit(
                        prof,
                        display,
                        $@"{hive.Name}\...\Uninstall\{sub}",
                        "Запись Uninstall в реестре",
                        $"В списке установленных программ найден «{prof.Name}».",
                        25));
                }
            }
            catch { }
        }
    }

    void ScanNetworkAndDrivers(ScanContext c, Action<SignalHit> addHit, CancellationToken ct)
    {
        // Drivers / Services
        try
        {
            using var svcRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (svcRoot != null)
            {
                foreach (var name in svcRoot.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    var prof = RobloxExecutorCatalog.Profiles.FirstOrDefault(p =>
                        p.ServiceAndDriverHints.Any(d => name.Contains(d, StringComparison.OrdinalIgnoreCase)) ||
                        (!p.IsCommonWord && p.Aliases.Any(a => name.Contains(a, StringComparison.OrdinalIgnoreCase))));

                    if (prof == null) continue;
                    c.Checked();
                    addHit(new SignalHit(
                        prof,
                        name,
                        $@"HKLM\SYSTEM\CurrentControlSet\Services\{name}",
                        "Служба / драйвер",
                        $"Обнаружена служба/драйвер, связанная с «{prof.Name}».",
                        35));
                }
            }
        }
        catch { }

        // Active TCP connections against known DomainHints (if any)
        try
        {
            var conns = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections();
            var remoteIps = conns.Select(x => x.RemoteEndPoint.Address).Distinct().ToHashSet();

            foreach (var prof in RobloxExecutorCatalog.Profiles.Where(p => p.DomainHints.Length > 0))
            {
                ct.ThrowIfCancellationRequested();
                foreach (var domain in prof.DomainHints)
                {
                    try
                    {
                        var ips = Dns.GetHostAddresses(domain);
                        if (ips.Any(remoteIps.Contains))
                        {
                            addHit(new SignalHit(
                                prof,
                                domain,
                                $"TCP -> {domain}",
                                "Активное сетевое соединение",
                                $"Обнаружено активное соединение с доменом «{domain}» ({prof.Name}).",
                                35,
                                ObservedAt: DateTimeOffset.Now));
                        }
                    }
                    catch { }
                }
            }
        }
        catch { }
    }

    static ExecutorProfile? MatchProfile(string text) =>
        RobloxExecutorCatalog.Profiles.FirstOrDefault(p =>
            p.Aliases.Any(a => text.Contains(a, StringComparison.OrdinalIgnoreCase)));

    static ExecutorProfile? MatchProfileByFolder(string folderName) =>
        RobloxExecutorCatalog.Profiles.FirstOrDefault(p =>
            p.FolderHints.Any(h => folderName.Equals(h, StringComparison.OrdinalIgnoreCase) ||
                                   (!p.IsCommonWord && folderName.Contains(h, StringComparison.OrdinalIgnoreCase))));

    static ExecutorProfile? MatchProfileByFile(string fileName) =>
        RobloxExecutorCatalog.Profiles.FirstOrDefault(p =>
            p.FileNameTokens.Any(t => fileName.Contains(t, StringComparison.OrdinalIgnoreCase)) ||
            (!p.IsCommonWord && p.Aliases.Any(a => fileName.Contains(a, StringComparison.OrdinalIgnoreCase))));

    static ExecutorProfile? MatchProfileByProcess(string procName, string windowTitle) =>
        RobloxExecutorCatalog.Profiles.FirstOrDefault(p =>
            p.ProcessAndWindowTokens.Any(t =>
                procName.Equals(t, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(windowTitle) && windowTitle.Contains(t, StringComparison.OrdinalIgnoreCase))));

    static string Rot13(string input)
    {
        char[] chars = input.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            char c = chars[i];
            if (c is >= 'a' and <= 'z') chars[i] = (char)('a' + (c - 'a' + 13) % 26);
            else if (c is >= 'A' and <= 'Z') chars[i] = (char)('A' + (c - 'A' + 13) % 26);
        }
        return new string(chars);
    }

    static bool IsTargetExtension(string ext) =>
        ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".lua", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".luau", StringComparison.OrdinalIgnoreCase) ||
        ext.Equals(".txt", StringComparison.OrdinalIgnoreCase);

    bool IsExcluded(string p) => exclusions?.Any(x =>
    {
        if (string.IsNullOrWhiteSpace(x)) return false;
        string root = Environment.ExpandEnvironmentVariables(x.Trim()).TrimEnd('\\', '/');
        return p.Equals(root, StringComparison.OrdinalIgnoreCase) ||
               p.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }) == true;

    static string GetParentProcessName(IntPtr processHandle)
    {
        try
        {
            var pbi = new PROCESS_BASIC_INFORMATION();
            int status = NtQueryInformationProcess(processHandle, 0, ref pbi, Marshal.SizeOf(pbi), out _);
            if (status == 0 && pbi.InheritedFromUniqueProcessId != IntPtr.Zero)
            {
                using var parent = Process.GetProcessById(pbi.InheritedFromUniqueProcessId.ToInt32());
                return parent.ProcessName;
            }
        }
        catch { }
        return "неизвестно";
    }

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass,
        ref PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }
}
