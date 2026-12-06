namespace RSSChecker.Scanning;

public sealed class ExecutorProfile
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string[] Aliases { get; init; }
    public bool IsCommonWord { get; init; }

    /// <summary>Типичные папки (пометка в StatusNote, если требует проверки в VM)</summary>
    public string[] FolderHints { get; init; } = [];
    public string[] FileNameTokens { get; init; } = [];
    public string[] ProcessAndWindowTokens { get; init; } = [];
    public string[] RegistryKeyHints { get; init; } = [];
    public string[] ServiceAndDriverHints { get; init; } = [];
    public string[] DomainHints { get; init; } = [];
    public string[] KnownSha256 { get; init; } = [];
    public string VerificationNote { get; init; } = "требует проверки";
}

public static class RobloxExecutorCatalog
{
    /// <summary>Характерные папки, которые создают практически все Roblox-экзекьюторы</summary>
    public static readonly string[] ExecutorStructureFolders =
    [
        "workspace", "autoexec", "scripts", "bin"
    ];

    /// <summary>Характерные API-строки Lua/Luau-окружения экзекьюторов (помогают находить переименованные билды)</summary>
    public static readonly string[] ExecutorApiStrings =
    [
        "loadstring",
        "getgenv",
        "hookfunction",
        "identifyexecutor",
        "getexecutorname",
        "getrenv",
        "getrawmetatable",
        "setreadonly",
        "cloneref",
        "newcclosure",
        "fireclickdetector",
        "sethiddenproperty"
    ];

    public static readonly ExecutorProfile[] Profiles =
    [
        new ExecutorProfile
        {
            Id = "xeno",
            Name = "Xeno",
            Aliases = ["xeno", "xeno.exe", "xeno_injector", "xeno injector"],
            IsCommonWord = false,
            FolderHints = ["Xeno", "XenoExecutor"],
            FileNameTokens = ["xeno.exe", "xeno.dll", "xeno_"],
            ProcessAndWindowTokens = ["xeno"],
            RegistryKeyHints = [@"Software\Xeno"], // требует проверки в VM
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки (снять с реального билда)
            VerificationNote = "Базовые имена/папки известны; ключи реестра, домены и SHA-256 требуют проверки на актуальном билде."
        },
        new ExecutorProfile
        {
            Id = "solara",
            Name = "Solara",
            Aliases = ["solara", "solara.exe", "solara_bootstrapper", "getsolara"],
            IsCommonWord = false,
            FolderHints = ["Solara", "SolaraV3"],
            FileNameTokens = ["solara.exe", "solara_bootstrapper", "solara.dll"],
            ProcessAndWindowTokens = ["solara"],
            RegistryKeyHints = [@"Software\Solara"], // требует проверки в VM
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = ["getsolara.dev"], // требует проверки актуальности
            KnownSha256 = [], // требует проверки
            VerificationNote = "Папка Solara / SolaraV3 и bootstrapper известны; ключи реестра и SHA-256 требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "wave",
            Name = "Wave",
            Aliases = ["wave_executor", "getwave", "wave.exe", "wave_ui"],
            IsCommonWord = true, // Встречается в легитимном ПО (Wave Browser и др.) -> минимум 2 сигнала!
            FolderHints = ["Wave", "WaveExecutor"],
            FileNameTokens = ["wave_executor", "wave.exe", "wave.dll", "getwave"],
            ProcessAndWindowTokens = ["wave executor", "getwave"],
            RegistryKeyHints = [@"Software\Wave"], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = ["getwave.gg"], // требует проверки актуальности
            KnownSha256 = [], // требует проверки
            VerificationNote = "Короткое общее слово: требуется >= 2 независимых сигнала. Конкретные ветки реестра и хеши требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "volt",
            Name = "Volt",
            Aliases = ["volt_executor", "volt.exe", "voltinjector"],
            IsCommonWord = true, // Общее слово -> минимум 2 сигнала!
            FolderHints = ["Volt", "VoltExecutor"], // требует проверки
            FileNameTokens = ["volt_executor", "voltinjector", "volt.dll"],
            ProcessAndWindowTokens = ["volt executor"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Короткое общее слово: требуется >= 2 независимых сигнала. Точные пути и реестр требуют проверки в песочнице."
        },
        new ExecutorProfile
        {
            Id = "velocity",
            Name = "Velocity",
            Aliases = ["velocity_executor", "velocity.exe", "velocityinjector"],
            IsCommonWord = true, // Встречается в легитимном ПО -> минимум 2 сигнала!
            FolderHints = ["Velocity", "VelocityExecutor"], // требует проверки
            FileNameTokens = ["velocity_executor", "velocityinjector", "velocity.dll"],
            ProcessAndWindowTokens = ["velocity executor"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Общее слово: требуется >= 2 независимых сигнала. Точные пути, драйверы и SHA-256 требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "potassium",
            Name = "Potassium",
            Aliases = ["potassium", "potassium.exe", "potassium_executor"],
            IsCommonWord = false,
            FolderHints = ["Potassium"], // требует проверки
            FileNameTokens = ["potassium.exe", "potassium.dll", "potassium_"],
            ProcessAndWindowTokens = ["potassium"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Имена бинарников заданы по названию инструмента; точные артефакты требуют проверки в песочнице."
        },
        new ExecutorProfile
        {
            Id = "volcano",
            Name = "Volcano",
            Aliases = ["volcano_executor", "volcano.exe", "volcanoinjector"],
            IsCommonWord = true, // Может встречаться в легитимном ПО -> минимум 2 сигнала!
            FolderHints = ["Volcano", "VolcanoExecutor"], // требует проверки
            FileNameTokens = ["volcano_executor", "volcano.exe", "volcano.dll"],
            ProcessAndWindowTokens = ["volcano executor"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Общее слово: требуется >= 2 независимых сигнала. Точные артефакты требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "synapse_z",
            Name = "Synapse Z",
            Aliases = ["synapsez", "synapse z", "synapse_z", "synz"],
            IsCommonWord = false,
            FolderHints = ["Synapse Z", "SynapseZ", "synz"],
            FileNameTokens = ["synapsez", "synapse z", "synapse_z", "synz.exe", "synz.dll"],
            ProcessAndWindowTokens = ["synapse z", "synapsez"],
            RegistryKeyHints = [@"Software\SynapseZ"], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Типичные имена папок/файлов Synapse Z; точные ключи реестра и SHA-256 требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "sirhurt",
            Name = "SirHurt",
            Aliases = ["sirhurt", "sirhurt.exe", "sirhurt_v5"],
            IsCommonWord = false,
            FolderHints = ["SirHurt", "SirHurt V5"],
            FileNameTokens = ["sirhurt", "sirhurt.exe", "sirhurt.dll"],
            ProcessAndWindowTokens = ["sirhurt"],
            RegistryKeyHints = [@"Software\SirHurt"], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = ["sirhurt.net"], // требует проверки актуальности
            KnownSha256 = [], // требует проверки
            VerificationNote = "Известное семейство; точные пути новых версий и SHA-256 требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "cosmic",
            Name = "Cosmic",
            Aliases = ["cosmic_executor", "cosmic.exe", "cosmicinjector"],
            IsCommonWord = true, // Встречается в играх/драйверах -> минимум 2 сигнала!
            FolderHints = ["Cosmic", "CosmicExecutor"], // требует проверки
            FileNameTokens = ["cosmic_executor", "cosmicinjector", "cosmic.dll"],
            ProcessAndWindowTokens = ["cosmic executor"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Общее слово: требуется >= 2 независимых сигнала. Точные артефакты требуют проверки."
        },
        new ExecutorProfile
        {
            Id = "madium",
            Name = "Madium / Medium",
            Aliases = ["madium", "madium.exe", "medium_executor", "mediuminjector"],
            IsCommonWord = true, // "Medium" — общее слово -> минимум 2 сигнала!
            FolderHints = ["Madium", "MediumExecutor"], // требует проверки
            FileNameTokens = ["madium", "medium_executor", "mediuminjector"],
            ProcessAndWindowTokens = ["madium", "medium executor"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Уточнить точное написание (Madium / Medium) на реальном билде; при 'Medium' требуется >= 2 сигнала."
        },
        new ExecutorProfile
        {
            Id = "real",
            Name = "real",
            Aliases = ["real_executor", "realinjector"],
            IsCommonWord = true, // Крайне частое слово (Realtek, Unreal, real...) -> строго >= 2 сигнала!
            FolderHints = ["real_executor"], // требует проверки
            FileNameTokens = ["real_executor", "realinjector"],
            ProcessAndWindowTokens = ["real executor"],
            RegistryKeyHints = [], // требует проверки
            ServiceAndDriverHints = [], // требует проверки
            DomainHints = [], // требует проверки
            KnownSha256 = [], // требует проверки
            VerificationNote = "Очень короткое общее слово ('real'): поиск по голому 'real' отключён во избежание ложных срабатываний на Realtek/Unreal; требуется >= 2 сигнала и точные артефакты из VM."
        }
    ];
}
