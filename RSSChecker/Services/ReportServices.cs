using System.Net.Http;
using System.Text;
using System.Text.Json;
using RSSChecker.Models;

namespace RSSChecker.Services;

public sealed class AppDataService
{
    readonly string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RSSChecker");
    readonly string roamingDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "RSSChecker");

    public string DatabasePath => Path.Combine(dir, "threat-db.json");
    public string SettingsPath => Path.Combine(dir, "settings.json");
    public string HistoryPath => Path.Combine(roamingDir, "history.json");

    static readonly JsonSerializerOptions json = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    public async Task<ThreatDatabase> LoadDatabaseAsync()
    {
        Directory.CreateDirectory(dir);
        if (!File.Exists(DatabasePath))
        {
            var d = new ThreatDatabase();
            await SaveDatabaseAsync(d);
            return d;
        }
        try
        {
            return JsonSerializer.Deserialize<ThreatDatabase>(await File.ReadAllTextAsync(DatabasePath), json) ?? new();
        }
        catch
        {
            return new();
        }
    }

    public Task SaveDatabaseAsync(ThreatDatabase db) =>
        File.WriteAllTextAsync(DatabasePath, JsonSerializer.Serialize(db, json));

    public async Task<AppSettings> LoadSettingsAsync()
    {
        Directory.CreateDirectory(dir);
        try
        {
            return File.Exists(SettingsPath)
                ? JsonSerializer.Deserialize<AppSettings>(await File.ReadAllTextAsync(SettingsPath), json) ?? new()
                : new();
        }
        catch
        {
            return new();
        }
    }

    public Task SaveSettingsAsync(AppSettings s) =>
        File.WriteAllTextAsync(SettingsPath, JsonSerializer.Serialize(s, json));

    public async Task<List<ScanReport>> LoadHistoryAsync()
    {
        Directory.CreateDirectory(roamingDir);

        if (!File.Exists(HistoryPath))
        {
            await WriteEmptyHistoryAsync();
            return [];
        }

        try
        {
            string raw = await File.ReadAllTextAsync(HistoryPath);
            if (string.IsNullOrWhiteSpace(raw))
            {
                await WriteEmptyHistoryAsync();
                return [];
            }

            var list = JsonSerializer.Deserialize<List<ScanReport>>(raw, json);
            if (list is null)
            {
                await WriteEmptyHistoryAsync();
                return [];
            }

            return list;
        }
        catch
        {
            await WriteEmptyHistoryAsync();
            return [];
        }
    }

    public async Task SaveHistoryAsync(ScanReport report)
    {
        Directory.CreateDirectory(roamingDir);
        var history = await LoadHistoryAsync();
        history.Insert(0, report);
        await File.WriteAllTextAsync(HistoryPath, JsonSerializer.Serialize(history, json));
    }

    public Task ClearHistoryAsync()
    {
        Directory.CreateDirectory(roamingDir);
        return WriteEmptyHistoryAsync();
    }

    Task WriteEmptyHistoryAsync() =>
        File.WriteAllTextAsync(HistoryPath, "[]");
}

public sealed class IndicatorFeedService
{
    static readonly HttpClient client = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    public async Task<ThreatDatabase> FetchAsync(string url, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidDataException("Enter a public HTTPS JSON feed address.");

        using var req = new HttpRequestMessage(HttpMethod.Get, uri);
        req.Headers.UserAgent.ParseAdd("RSSChecker/1.0");

        using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        resp.EnsureSuccessStatusCode();

        if (resp.Content.Headers.ContentLength > 20_000_000)
            throw new InvalidDataException("Feed exceeds the 20 MB safety limit.");

        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[81920];
        int n;
        while ((n = await stream.ReadAsync(buf, ct)) > 0)
        {
            if (ms.Length + n > 20_000_000)
                throw new InvalidDataException("Feed exceeds the 20 MB safety limit.");
            await ms.WriteAsync(buf.AsMemory(0, n), ct);
        }

        var db = JsonSerializer.Deserialize<ThreatDatabase>(ms.ToArray(), new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
            ?? throw new InvalidDataException("Feed is not a valid RSS Checker indicator database.");

        if (db.Entries.Count > 250_000)
            throw new InvalidDataException("Feed contains too many entries.");

        foreach (var e in db.Entries)
        {
            if (e.Sha256.Length != 64 || !e.Sha256.All(Uri.IsHexDigit))
                throw new InvalidDataException("Feed has an invalid SHA-256 value.");
            if (e.Sources.Count == 0 || e.Sources.Any(s => !Uri.TryCreate(s, UriKind.Absolute, out var source) || source.Scheme is not ("http" or "https")))
                throw new InvalidDataException("Every indicator must provide at least one HTTP(S) source URL.");
            if (string.IsNullOrWhiteSpace(e.Category))
                throw new InvalidDataException("Every indicator requires a category.");
            e.Confirmed = e.Confirmed && e.Sources.Distinct(StringComparer.OrdinalIgnoreCase).Count() >= 2;
        }

        db.Source = uri.GetLeftPart(UriPartial.Authority);
        db.UpdatedAt = DateTimeOffset.Now;
        return db;
    }

    public async Task<int> MergeAsync(AppDataService store, string url, CancellationToken ct)
    {
        var fresh = await FetchAsync(url, ct);
        var current = await store.LoadDatabaseAsync();
        var map = current.Entries.ToDictionary(x => x.Sha256, x => x, StringComparer.OrdinalIgnoreCase);

        foreach (var e in fresh.Entries)
        {
            if (map.TryGetValue(e.Sha256, out var old))
            {
                old.Sources = old.Sources.Concat(e.Sources).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                old.Confirmed = (old.Confirmed || e.Confirmed) && old.Sources.Count >= 2;
                if (string.IsNullOrWhiteSpace(old.Name)) old.Name = e.Name;
                if (string.IsNullOrWhiteSpace(old.Category) || old.Category == "General") old.Category = e.Category;
            }
            else
            {
                map[e.Sha256] = e;
            }
        }

        current.Entries = map.Values.ToList();
        current.Source = url;
        current.UpdatedAt = DateTimeOffset.Now;
        await store.SaveDatabaseAsync(current);
        return fresh.Entries.Count;
    }
}

public static class ReportExport
{
    static readonly JsonSerializerOptions exportJson = new() { WriteIndented = true };

    public static Task JsonAsync(ScanReport r, string p) =>
        File.WriteAllTextAsync(p, JsonSerializer.Serialize(r, exportJson), Encoding.UTF8);

    public static Task HistoryJsonAsync(IEnumerable<ScanReport> reports, string p) =>
        File.WriteAllTextAsync(p, JsonSerializer.Serialize(reports, exportJson), Encoding.UTF8);

    public static Task TxtAsync(ScanReport r, string p)
    {
        var sb = new StringBuilder();
        AppendReportTxt(sb, r);
        return File.WriteAllTextAsync(p, sb.ToString(), Encoding.UTF8);
    }

    public static Task HistoryTxtAsync(IEnumerable<ScanReport> reports, string p)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== RSS Checker — История проверок ===");
        sb.AppendLine($"Экспортировано: {DateTimeOffset.Now:dd.MM.yyyy HH:mm:ss}");
        sb.AppendLine();

        foreach (var r in reports)
        {
            AppendReportTxt(sb, r);
            sb.AppendLine(new string('-', 60));
        }

        return File.WriteAllTextAsync(p, sb.ToString(), Encoding.UTF8);
    }

    static void AppendReportTxt(StringBuilder sb, ScanReport r)
    {
        sb.AppendLine($"Дата и время: {r.TimestampDisplay}");
        sb.AppendLine($"Режим: {r.Mode}");
        sb.AppendLine($"Проверено объектов: {r.ObjectsChecked}");
        sb.AppendLine($"Найдено инжекторов: {r.FoundInjectorsCount}");
        sb.AppendLine($"Подозрительные файлы: {r.SuspiciousFilesCount}");
        sb.AppendLine();

        if (r.Findings.Count == 0)
        {
            sb.AppendLine("Находок не обнаружено.");
            return;
        }

        sb.AppendLine("Список находок:");
        foreach (var f in r.Findings)
        {
            sb.AppendLine($"  - [{f.LevelDisplay}] {f.InjectorDisplayName}");
            sb.AppendLine($"    Путь: {f.PathDisplay}");
            sb.AppendLine($"    Источник: {f.SourceDisplay}");
            if (!string.IsNullOrWhiteSpace(f.Reason))
                sb.AppendLine($"    Причина: {f.Reason}");
        }
    }

    public static Task HtmlAsync(ScanReport r, string p)
    {
        static string E(string s) => System.Net.WebUtility.HtmlEncode(s);
        string rows = string.Join("", r.Findings.Select(f =>
            $"<tr><td>{E(f.Status.ToString())}</td><td>{E(f.Name)}</td><td>{E(f.Category)}</td><td>{E(f.Path)}</td><td>{E(f.Sha256)}</td><td>{E(f.Source)}</td><td>{E(f.Reason)}</td><td>{E(f.CheckedAt.ToString("O"))}</td></tr>"));
        string html = $"<!doctype html><meta charset='utf-8'><title>RSS Checker report</title><style>body{{font:14px Segoe UI;background:#0A0A0F;color:#E5E7EB;padding:28px}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #232332;padding:8px;text-align:left;overflow-wrap:anywhere}}th{{background:#14141C;color:#A78BFA}}</style><h1>RSS Checker report</h1><p>{E(r.Mode)} · {E(r.StartedAt.ToString("O"))} — {E(r.FinishedAt?.ToString("O") ?? "in progress")} · {r.ObjectsChecked} checked</p><table><tr><th>Status</th><th>Object</th><th>Category</th><th>Path</th><th>SHA-256</th><th>Source</th><th>Reason</th><th>Checked</th></tr>{rows}</table><h2>Coverage notes</h2><ul>{string.Join("", r.Notes.Select(n => $"<li>{E(n)}</li>"))}</ul>";
        return File.WriteAllTextAsync(p, html);
    }
}
