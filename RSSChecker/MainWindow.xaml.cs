using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Navigation;
using System.Windows.Threading;
using Microsoft.Win32;
using RSSChecker.Models;
using RSSChecker.Scanning;
using RSSChecker.Services;

namespace RSSChecker;

public partial class MainWindow : Window
{
    readonly AppDataService store = new();
    readonly ObservableCollection<Finding> findings = [];
    readonly CancellationTokenSource lifetime = new();

    AppSettings settings = new();
    List<ScanReport> historyEntries = [];
    ScanReport? latest;
    ScanReport? selectedHistoryReport;
    ICollectionView? resultsView;
    CancellationTokenSource? scanCts;
    ScanContext? activeScanCtx;
    DispatcherTimer? scanUiTimer;
    int scanTickCount;
    bool scanning;
    bool fullMode;
    bool isRussian = true;
    string selectedPath = "";

    public MainWindow()
    {
        InitializeComponent();

        resultsView = CollectionViewSource.GetDefaultView(findings);
        resultsView.Filter = FilterFinding;
        ResultsGrid.ItemsSource = resultsView;
        HomeFindingsList.ItemsSource = findings;

        StateChanged += OnWindowStateChanged;
        Loaded += OnLoaded;
        Closed += (_, _) =>
        {
            scanCts?.Cancel();
            lifetime.Cancel();
        };
    }

    async void OnLoaded(object? sender, RoutedEventArgs e)
    {
        settings = await store.LoadSettingsAsync();
        if (string.IsNullOrWhiteSpace(settings.Language))
            settings.Language = "Русский";

        isRussian = settings.Language != "English";
        ApplyLanguage();
        UpdateNavHighlight(NavScanBtn);
        UpdateModeCards();

        HistoryPathHint.Text = store.HistoryPath;
        await RefreshHistoryAsync();
    }

    #region Custom Frameless Window Controls

    void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Maximized)
        {
            WindowFrame.Margin = new Thickness(0);
            WindowFrame.CornerRadius = new CornerRadius(0);
            MaxBtn.Content = "❐";
        }
        else
        {
            WindowFrame.Margin = new Thickness(10);
            WindowFrame.CornerRadius = new CornerRadius(12);
            MaxBtn.Content = "□";
        }
    }

    void Minimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    void Maximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    void Close_Click(object sender, RoutedEventArgs e) => Close();

    void AuthorLink_RequestNavigate(object sender, RequestNavigateEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch { }
        e.Handled = true;
    }

    #endregion

    #region Navigation

    void NavScan_Click(object sender, RoutedEventArgs e) => Navigate(ScanPage, NavScanBtn);
    void NavResults_Click(object sender, RoutedEventArgs e) => Navigate(ResultsPage, NavResultsBtn);
    void NavHistory_Click(object sender, RoutedEventArgs e) => Navigate(HistoryPage, NavHistoryBtn);

    void Navigate(FrameworkElement page, Button activeNav)
    {
        UpdateNavHighlight(activeNav);

        if (page.Visibility == Visibility.Visible) return;

        ScanPage.Visibility = Visibility.Collapsed;
        ResultsPage.Visibility = Visibility.Collapsed;
        HistoryPage.Visibility = Visibility.Collapsed;

        page.Visibility = Visibility.Visible;
        page.Opacity = 0;
        page.BeginAnimation(OpacityProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(160))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });
    }

    void UpdateNavHighlight(Button active)
    {
        var transparent = Brushes.Transparent;
        var activeBg = (Brush)FindResource("SurfaceActive");
        var activeBorder = (Brush)FindResource("BorderHover");
        var textPrimary = (Brush)FindResource("TextPrimary");
        var textSecondary = (Brush)FindResource("TextSecondary");

        foreach (var btn in new[] { NavScanBtn, NavResultsBtn, NavHistoryBtn })
        {
            bool isSelected = btn == active;
            btn.Background = isSelected ? activeBg : transparent;
            btn.BorderBrush = isSelected ? activeBorder : transparent;
            btn.Foreground = isSelected ? textPrimary : textSecondary;
        }
    }

    void AnimateProgress(double target)
    {
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        Progress.BeginAnimation(ProgressBar.ValueProperty,
            new DoubleAnimation(Progress.Value, target, TimeSpan.FromMilliseconds(260)) { EasingFunction = ease });
        PercentText.Text = $"{Math.Round(target)}%";
    }

    void StartScanTimer()
    {
        scanTickCount = 0;
        scanUiTimer?.Stop();
        scanUiTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        scanUiTimer.Tick += (_, _) =>
        {
            if (!scanning || activeScanCtx == null) return;
            scanTickCount++;

            string[] ruPhrases =
            [
                "Идёт проверка системы…",
                "Проверяем файлы и подписи…",
                "Анализируем запущенные процессы…",
                "Ищем следы в Prefetch и реестре…",
                "Сверяем сигнатуры инжекторов…"
            ];
            string[] enPhrases =
            [
                "Scanning system…",
                "Verifying files and signatures…",
                "Analyzing running processes…",
                "Checking Prefetch and registry traces…",
                "Matching injector signatures…"
            ];

            int checkedNow = activeScanCtx.Report.ObjectsChecked;
            LastScanText.Text = isRussian
                ? $"Проверено объектов: {checkedNow:N0}…"
                : $"Objects checked: {checkedNow:N0}…";

            if (scanTickCount % 7 == 0)
            {
                var list = isRussian ? ruPhrases : enPhrases;
                int idx = (scanTickCount / 7) % list.Length;
                ProtectionText.Text = list[idx];
            }
        };
        scanUiTimer.Start();
    }

    void StopScanTimer()
    {
        scanUiTimer?.Stop();
    }

    #endregion

    #region Mode Selection & Scanning

    void SelectQuickMode_Click(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (scanning) return;
        fullMode = false;
        UpdateModeCards();
    }

    void SelectFullMode_Click(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (scanning) return;
        fullMode = true;
        UpdateModeCards();
    }

    void UpdateModeCards()
    {
        var activeBg = (Brush)FindResource("SurfaceActive");
        var normalBg = (Brush)FindResource("AppBgSecondary");
        var accent = (Brush)FindResource("Accent");
        var normalBorder = (Brush)FindResource("Border");

        QuickModeCard.Background = !fullMode ? activeBg : normalBg;
        QuickModeCard.BorderBrush = !fullMode ? accent : normalBorder;
        QuickModeCard.BorderThickness = new Thickness(!fullMode ? 1.5 : 1);

        FullModeCard.Background = fullMode ? activeBg : normalBg;
        FullModeCard.BorderBrush = fullMode ? accent : normalBorder;
        FullModeCard.BorderThickness = new Thickness(fullMode ? 1.5 : 1);
    }

    async void ScanAction_Click(object sender, RoutedEventArgs e)
    {
        if (scanning)
        {
            scanCts?.Cancel();
            return;
        }
        await RunScan(fullMode);
    }

    async Task RunScan(bool full)
    {
        if (scanning) return;
        scanning = true;
        scanCts = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);

        findings.Clear();
        UpdateEmptyState();
        ViewResultsBtn.Visibility = Visibility.Collapsed;

        latest = new ScanReport
        {
            Mode = full
                ? (isRussian ? "Полная проверка" : "Full scan")
                : (isRussian ? "Быстрая проверка" : "Quick scan")
        };

        Progress.BeginAnimation(ProgressBar.ValueProperty, null);
        Progress.Value = 0;
        PercentText.Text = "0%";
        StatusIcon.Text = "⏳";
        ProtectionText.Text = isRussian ? "Идёт проверка…" : "Scanning your device…";
        LastScanText.Text = isRussian ? "Пожалуйста, подождите немного" : "Please wait a moment";
        PhaseText.Text = isRussian ? "Подготовка…" : "Preparing…";
        ScanActionBtn.Content = isRussian ? "Остановить" : "Stop scan";
        StartScanTimer();

        try
        {
            TrustEvaluator.ClearCache();
            var db = await store.LoadDatabaseAsync();
            IScanner[] scanners = full
                ? [
                    new ProcessScanner(settings.Exclusions),
                    new FileSystemScanner(true, settings.Exclusions, settings.ScanSensitivity),
                    new RobloxExecutorScanner(true, settings.Exclusions),
                    new PersistenceScanner(),
                    new GameIntegrityScanner(),
                    new SecurityArtifactsScanner()
                  ]
                : [
                    new ProcessScanner(settings.Exclusions),
                    new FileSystemScanner(false, settings.Exclusions, settings.ScanSensitivity),
                    new RobloxExecutorScanner(false, settings.Exclusions),
                    new PersistenceScanner(),
                    new SecurityArtifactsScanner()
                  ];

            var scanCtx = new ScanContext(latest, db, new Progress<(string Phase, int Percent)>(_ => { }));
            activeScanCtx = scanCtx;

            await Task.Run(async () =>
            {
                for (int i = 0; i < scanners.Length; i++)
                {
                    scanCts.Token.ThrowIfCancellationRequested();
                    string stepName = LocalizeScannerName(scanners[i].Name);

                    await Dispatcher.InvokeAsync(() =>
                    {
                        PhaseText.Text = $"{stepName} ({i + 1}/{scanners.Length})";
                    });

                    await scanners[i].ScanAsync(scanCtx, scanCts.Token);

                    await Dispatcher.InvokeAsync(() =>
                    {
                        SyncFindingsSorted(latest.Findings);
                        UpdateEmptyState();
                        AnimateProgress((i + 1) * 100.0 / scanners.Length);
                    });
                }
            }, scanCts.Token);

            latest.FinishedAt = DateTimeOffset.Now;
            SyncFindingsSorted(latest.Findings);
            UpdateEmptyState();
            await store.SaveHistoryAsync(latest);
            await RefreshHistoryAsync();
            await RefreshOverviewAsync();

            PhaseText.Text = isRussian ? "Проверка завершена" : "Scan complete";
            int injectors = latest.FoundInjectorsCount;
            int suspicious = latest.SuspiciousFilesCount;

            if (injectors == 0 && suspicious == 0)
            {
                StatusIcon.Text = "✓";
                ProtectionText.Text = isRussian ? "Инжекторы не обнаружены" : "No injectors found";
            }
            else
            {
                StatusIcon.Text = "!";
                ProtectionText.Text = isRussian
                    ? $"Найдено инжекторов: {injectors} · Подозрительных: {suspicious}"
                    : $"Injectors found: {injectors} · Suspicious: {suspicious}";
                ViewResultsBtn.Visibility = Visibility.Visible;
            }
        }
        catch (OperationCanceledException)
        {
            StatusIcon.Text = "🛡";
            PhaseText.Text = isRussian ? "Проверка остановлена" : "Scan cancelled";
            ProtectionText.Text = isRussian ? "Проверка прервана" : "Scan stopped";
        }
        catch (Exception ex)
        {
            StatusIcon.Text = "!";
            PhaseText.Text = isRussian ? "Ошибка проверки" : "Scan error";
            ProtectionText.Text = ex.Message;
        }
        finally
        {
            StopScanTimer();
            scanning = false;
            ScanActionBtn.Content = isRussian ? "Начать проверку" : "Start scan";
        }
    }

    string LocalizeScannerName(string name)
    {
        if (!isRussian) return name;
        return name switch
        {
            "Processes" => "Проверка запущенных программ",
            "File System" => "Проверка файлов",
            "Persistence" => "Проверка автозагрузки",
            "Game Integrity" => "Проверка целостности",
            "Security Artifacts" => "Проверка системных следов",
            "Traces & artifacts" => "Проверка следов запуска",
            "Roblox executors" => "Проверка Roblox-инжекторов",
            _ => name
        };
    }

    #endregion

    #region Results, History & Language

    void Filters_Changed(object sender, RoutedEventArgs e)
    {
        resultsView?.Refresh();
        UpdateEmptyState();
    }

    void SyncFindingsSorted(IEnumerable<Finding> source)
    {
        var sorted = source
            .OrderBy(f => f.StatusSortOrder)
            .ThenByDescending(f => f.RiskScore)
            .ThenBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        findings.Clear();
        foreach (var item in sorted)
            findings.Add(item);
    }

    bool FilterFinding(object item)
    {
        if (item is not Finding f) return false;
        string q = SearchBox?.Text?.Trim() ?? "";
        if (q.Length > 0 && !$"{f.Name} {f.Path} {f.Category} {f.Sha256} {f.DetectedTool} {f.Source}".Contains(q, StringComparison.OrdinalIgnoreCase))
            return false;

        string status = (StatusFilter?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "";
        if (string.IsNullOrEmpty(status) || status == "Все статусы" || status == "All statuses")
            return true;

        return status.Equals(f.StatusDisplay, StringComparison.OrdinalIgnoreCase);
    }

    void HomeFinding_Selected(object sender, SelectionChangedEventArgs e)
    {
        if (HomeFindingsList.SelectedItem is not Finding f) return;
        HomeFindingsList.SelectedItem = null;
        Navigate(ResultsPage, NavResultsBtn);
        ResultsGrid.SelectedItem = f;
        ResultsGrid.ScrollIntoView(f);
    }

    void Finding_Selected(object sender, SelectionChangedEventArgs e)
    {
        if (ResultsGrid.SelectedItem is not Finding f) return;
        selectedPath = f.Path;
        DetailName.Text = f.InjectorDisplayName;
        DetailStatus.Text = $"{f.LevelDisplay} ({f.StatusDisplay}) · Риск: {f.RiskScore}/100";
        DetailCategory.Text = $"{f.Category} · {f.SourceDisplay}";
        DetailPath.Text = f.PathDisplay;
        DetailSignature.Text = f.Signature;
        DetailHash.Text = string.IsNullOrWhiteSpace(f.Sha256) ? "Не вычислен" : f.Sha256;
        DetailReason.Text = f.Reason;
        DetailDate.Text = f.LastDetectedDisplay;
        DetailEvidencesList.ItemsSource = f.Evidences;
        OpenFolderBtn.IsEnabled = !string.IsNullOrWhiteSpace(f.Path) && (File.Exists(f.Path) || Directory.Exists(f.Path));

        DetailColumn.Width = new GridLength(360);
    }

    void CloseDetails_Click(object sender, RoutedEventArgs e) => DetailColumn.Width = new GridLength(0);

    void OpenFolder_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(selectedPath)) return;
        try
        {
            if (File.Exists(selectedPath))
                Process.Start("explorer.exe", $"/select,\"{selectedPath}\"");
            else if (Directory.Exists(selectedPath))
                Process.Start("explorer.exe", $"\"{selectedPath}\"");
        }
        catch { }
    }

    async void ExportHtml_Click(object sender, RoutedEventArgs e)
    {
        if (latest == null) return;
        try
        {
            Directory.CreateDirectory(settings.ReportDirectory);
            string path = Path.Combine(settings.ReportDirectory, $"RSS-Scan-{DateTime.Now:yyyyMMdd-HHmmss}.html");
            await ReportExport.HtmlAsync(latest, path);
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "RSS Checker", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    void HistoryItem_Selected(object sender, SelectionChangedEventArgs e)
    {
        if (HistoryList.SelectedItem is not ScanReport r)
        {
            selectedHistoryReport = null;
            HistoryDetailPanel.Visibility = Visibility.Collapsed;
            HistoryDetailPlaceholder.Visibility = Visibility.Visible;
            return;
        }

        selectedHistoryReport = r;
        HistoryDetailMode.Text = string.IsNullOrWhiteSpace(r.Mode) ? "Проверка" : r.Mode;
        HistoryDetailDate.Text = r.TimestampDisplay;
        HistoryDetailInjectors.Text = r.FoundInjectorsCount.ToString();
        HistoryDetailSuspicious.Text = r.SuspiciousFilesCount.ToString();
        HistoryDetailObjects.Text = isRussian
            ? $"Проверено объектов: {r.ObjectsChecked:N0}"
            : $"Objects checked: {r.ObjectsChecked:N0}";

        var sorted = r.Findings
            .OrderBy(f => f.StatusSortOrder)
            .ThenByDescending(f => f.RiskScore)
            .ToList();

        HistoryDetailFindings.ItemsSource = sorted;
        HistoryDetailFindingsEmpty.Visibility = sorted.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        HistoryDetailPanel.Visibility = Visibility.Visible;
        HistoryDetailPlaceholder.Visibility = Visibility.Collapsed;
    }

    void HistoryOpenInResults_Click(object sender, RoutedEventArgs e)
    {
        if (selectedHistoryReport == null) return;
        latest = selectedHistoryReport;
        SyncFindingsSorted(latest.Findings);
        UpdateEmptyState();
        Navigate(ResultsPage, NavResultsBtn);
    }

    async void ClearHistory_Click(object sender, RoutedEventArgs e)
    {
        if (historyEntries.Count == 0) return;

        string msg = isRussian
            ? "Вы уверены, что хотите полностью очистить историю проверок?"
            : "Are you sure you want to clear all scan history?";
        string title = isRussian ? "Очистка истории" : "Clear History";

        if (MessageBox.Show(this, msg, title, MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;

        await store.ClearHistoryAsync();
        selectedHistoryReport = null;
        HistoryDetailPanel.Visibility = Visibility.Collapsed;
        HistoryDetailPlaceholder.Visibility = Visibility.Visible;
        await RefreshHistoryAsync();
    }

    async void ExportHistoryTxt_Click(object sender, RoutedEventArgs e)
    {
        if (historyEntries.Count == 0 && selectedHistoryReport == null) return;

        var dlg = new SaveFileDialog
        {
            Filter = "Текстовый файл (*.txt)|*.txt",
            DefaultExt = ".txt",
            FileName = $"RSS-History-{DateTime.Now:yyyyMMdd-HHmmss}.txt"
        };

        if (dlg.ShowDialog(this) != true) return;

        try
        {
            if (selectedHistoryReport != null)
                await ReportExport.TxtAsync(selectedHistoryReport, dlg.FileName);
            else
                await ReportExport.HistoryTxtAsync(historyEntries, dlg.FileName);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "RSS Checker", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    async void ExportHistoryJson_Click(object sender, RoutedEventArgs e)
    {
        if (historyEntries.Count == 0 && selectedHistoryReport == null) return;

        var dlg = new SaveFileDialog
        {
            Filter = "JSON файл (*.json)|*.json",
            DefaultExt = ".json",
            FileName = $"RSS-History-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };

        if (dlg.ShowDialog(this) != true) return;

        try
        {
            if (selectedHistoryReport != null)
                await ReportExport.JsonAsync(selectedHistoryReport, dlg.FileName);
            else
                await ReportExport.HistoryJsonAsync(historyEntries, dlg.FileName);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "RSS Checker", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    async Task RefreshHistoryAsync()
    {
        historyEntries = await store.LoadHistoryAsync();
        HistoryList.ItemsSource = historyEntries;
        HistoryEmpty.Visibility = historyEntries.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        latest ??= historyEntries.FirstOrDefault();

        if (latest != null && findings.Count == 0 && !scanning)
        {
            SyncFindingsSorted(latest.Findings);
            UpdateEmptyState();
        }

        if (historyEntries.Count > 0 && HistoryList.SelectedItem == null)
            HistoryList.SelectedIndex = 0;

        await RefreshOverviewAsync();
    }

    async Task RefreshOverviewAsync()
    {
        var r = latest ?? historyEntries.FirstOrDefault();
        if (r == null)
        {
            ObjectsValue.Text = "—";
            ConfirmedValue.Text = "0";
            ReviewValue.Text = "0";
            return;
        }

        ObjectsValue.Text = r.ObjectsChecked.ToString("N0");
        ConfirmedValue.Text = r.FoundInjectorsCount.ToString();
        ReviewValue.Text = r.SuspiciousFilesCount.ToString();
        LastScanText.Text = isRussian
            ? $"Последняя проверка: {r.TimestampDisplay} · {r.Mode}"
            : $"Last scan: {r.TimestampDisplay} · {r.Mode}";
    }

    void UpdateEmptyState()
    {
        if (ResultsEmpty == null) return;
        int count = resultsView?.Cast<object>().Count() ?? 0;
        ResultCount.Text = isRussian ? $"Найдено: {count}" : $"{count} result(s)";
        ResultsEmpty.Visibility = count > 0 ? Visibility.Collapsed : Visibility.Visible;

        if (HomeFindingsEmpty != null)
            HomeFindingsEmpty.Visibility = findings.Count > 0 ? Visibility.Collapsed : Visibility.Visible;
    }

    async void Lang_Click(object sender, RoutedEventArgs e)
    {
        isRussian = !isRussian;
        settings.Language = isRussian ? "Русский" : "English";
        ApplyLanguage();
        await RefreshOverviewAsync();
        await store.SaveSettingsAsync(settings);
    }

    void ApplyLanguage()
    {
        LangBtn.Content = isRussian ? "RU" : "EN";

        NavScanBtn.Content = isRussian ? "Сканирование" : "Scan";
        NavResultsBtn.Content = isRussian ? "Результаты" : "Results";
        NavHistoryBtn.Content = isRussian ? "История" : "History";

        if (!scanning)
        {
            ProtectionText.Text = isRussian ? "Готово к проверке" : "Ready to scan";
            if (latest == null)
                LastScanText.Text = isRussian ? "Выберите режим и нажмите кнопку справа" : "Choose a mode and click Start";
            PhaseText.Text = isRussian ? "Ожидание запуска" : "Ready";
            ScanActionBtn.Content = isRussian ? "Начать проверку" : "Start scan";
        }

        QuickTitle.Text = isRussian ? "⚡  Быстрая проверка" : "⚡  Quick Scan";
        QuickTimeText.Text = isRussian ? "~15 сек" : "~15 sec";
        QuickDesc.Text = isRussian
            ? "Проверяет активные программы, основные папки и автозагрузку."
            : "Checks running apps, common folders, and startup items.";

        FullTitle.Text = isRussian ? "🔍  Полная проверка" : "🔍  Full Scan";
        FullTimeText.Text = isRussian ? "~1–2 мин" : "~1–2 min";
        FullDesc.Text = isRussian
            ? "Глубокая проверка всех разделов, файлов и системных следов."
            : "Deep check across files, system locations, and artifacts.";

        ViewResultsBtn.Content = isRussian ? "Открыть результаты" : "View results";

        StatCheckedLabel.Text = isRussian ? "Проверено объектов:" : "Objects checked:";
        StatConfirmedLabel.Text = isRussian ? "Найдено инжекторов:" : "Injectors found:";
        StatReviewLabel.Text = isRussian ? "Подозрительные файлы:" : "Suspicious files:";
        StatReviewSub.Text = isRussian ? "требуют ручной проверки" : "need manual review";

        HomeFindingsTitle.Text = isRussian ? "Обнаруженные элементы" : "Detected items";
        HomeFindingsHint.Text = isRussian ? "Нажмите на элемент для подробностей" : "Click an item for details";
        HomeFindingsEmpty.Text = isRussian
            ? "Список пуст. Запустите проверку или выберите запись в истории."
            : "List is empty. Run a scan or pick a record from history.";

        ResultsTitle.Text = isRussian ? "Результаты проверки" : "Scan Results";
        ResultsSubtitle.Text = isRussian ? "Нажмите на строку, чтобы посмотреть подробности." : "Click any item to view details.";
        ExportHtmlBtn.Content = isRussian ? "Сохранить отчёт" : "Save report";
        ResultsEmpty.Text = isRussian
            ? "Пока нет результатов. Запустите проверку на главном экране."
            : "No results yet. Run a scan from the home screen.";

        if (StatusFilter.Items[0] is ComboBoxItem allItem)
            allItem.Content = isRussian ? "Все статусы" : "All statuses";

        ResultsGrid.Columns[0].Header = isRussian ? "Уровень" : "Level";
        ResultsGrid.Columns[1].Header = isRussian ? "Риск" : "Risk";
        ResultsGrid.Columns[2].Header = isRussian ? "Инжектор" : "Injector";
        ResultsGrid.Columns[3].Header = isRussian ? "Источник сигнала" : "Signal source";
        ResultsGrid.Columns[4].Header = isRussian ? "Путь" : "Path";

        DetailHeader.Text = isRussian ? "Подробности" : "Details";
        DetailPathLabel.Text = isRussian ? "ПУТЬ" : "PATH";
        DetailReasonLabel.Text = isRussian ? "ПРИЧИНА ОБНАРУЖЕНИЯ" : "REASON";
        OpenFolderBtn.Content = isRussian ? "Открыть в проводнике" : "Open in Explorer";

        HistoryTitle.Text = isRussian ? "История проверок" : "Scan History";
        HistorySubtitle.Text = isRussian ? "Выберите проверку из списка, чтобы открыть детальный отчёт." : "Select a scan from the list to view its details.";
        HistoryEmpty.Text = isRussian ? "Пока нет сохранённых проверок." : "No saved scans yet.";
        ExportHistoryTxtBtn.Content = isRussian ? "Экспорт в .txt" : "Export .txt";
        ExportHistoryJsonBtn.Content = isRussian ? "Экспорт в .json" : "Export .json";
        ClearHistoryBtn.Content = isRussian ? "Очистить историю" : "Clear history";
        HistoryOpenInResultsBtn.Content = isRussian ? "Открыть в таблице" : "Open in table";
        HistoryDetailPlaceholder.Text = isRussian ? "Выберите проверку слева, чтобы просмотреть её детали." : "Select a scan on the left to view its details.";

        UpdateEmptyState();
    }

    #endregion
}
