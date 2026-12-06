namespace RSSChecker.Models;

public sealed class UsnRecordEntry
{
    public string Volume { get; set; } = "";
    public long Usn { get; set; }
    public ulong FileReferenceNumber { get; set; }
    public ulong ParentFileReferenceNumber { get; set; }
    public string FileName { get; set; } = "";
    public string FullPath { get; set; } = "";
    public string Extension { get; set; } = "";
    public DateTimeOffset Timestamp { get; set; }
    public uint ReasonFlags { get; set; }
    public string ReasonDisplay { get; set; } = "";
    public bool IsDirectory { get; set; }
    public string MatchedTool { get; set; } = "";
    public string RenameOldName { get; set; } = "";
    public string RenameNewName { get; set; } = "";
    public string RenameDisplay => string.IsNullOrEmpty(RenameOldName) && string.IsNullOrEmpty(RenameNewName)
        ? ""
        : $"{RenameOldName} → {RenameNewName}";
    public bool IsSuspicious { get; set; }
    public string SuspiciousNote { get; set; } = "";
    public string TimestampDisplay => Timestamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
}

public sealed class UsnVolumeStatus
{
    public string Volume { get; set; } = "";
    public ulong JournalId { get; set; }
    public long FirstUsn { get; set; }
    public long NextUsn { get; set; }
    public ulong MaximumSize { get; set; }
    public int TotalRecordsRead { get; set; }
    public bool IsAvailable { get; set; }
    public string StatusNote { get; set; } = "";
    public List<string> TamperingFlags { get; set; } = [];
}

public sealed class UsnAnalysisResult
{
    public bool IsAdmin { get; set; }
    public string StatusMessage { get; set; } = "";
    public List<UsnVolumeStatus> Volumes { get; set; } = [];
    public List<UsnRecordEntry> AllEntries { get; set; } = [];
    public List<UsnRecordEntry> SuspiciousEntries { get; set; } = [];
    public List<string> TamperingAlerts { get; set; } = [];
}

public sealed class ServiceAuditEntry
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string ImagePath { get; set; } = "";
    public string ResolvedPath { get; set; } = "";
    public int ServiceType { get; set; }
    public string TypeDisplay { get; set; } = "";
    public bool IsKernelDriver => ServiceType is 1 or 2;
    public int StartMode { get; set; }
    public string StartDisplay { get; set; } = "";
    public DateTimeOffset? KeyLastWriteTime { get; set; }
    public DateTimeOffset? LastEventTime { get; set; }
    public string LastEventSummary { get; set; } = "";
    public bool IsSigned { get; set; }
    public bool IsTrustedPublisher { get; set; }
    public string SignatureSummary { get; set; } = "";
    public bool IsOutsideStandardPath { get; set; }
    public bool IsSuspicious { get; set; }
    public string SuspiciousReason { get; set; } = "";
    public string MatchedTool { get; set; } = "";
    public string KeyLastWriteDisplay => KeyLastWriteTime?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") ?? "—";
    public string LastEventTimeDisplay => LastEventTime?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") ?? "—";
}

public sealed class EventLogFindingEntry
{
    public string Channel { get; set; } = "";
    public int EventId { get; set; }
    public DateTimeOffset Timestamp { get; set; }
    public string Provider { get; set; } = "";
    public string TargetOrTool { get; set; } = "";
    public string Summary { get; set; } = "";
    public bool IsLogCleared { get; set; }
    public bool IsSuspicious { get; set; }
    public string TimestampDisplay => Timestamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
}

public sealed class TimelineEvent
{
    public DateTimeOffset Timestamp { get; set; }
    public string Source { get; set; } = ""; // USN / EventLog / Prefetch / BAM / Служба
    public string ToolOrTarget { get; set; } = "";
    public string ActionSummary { get; set; } = "";
    public string Details { get; set; } = "";
    public string Severity { get; set; } = "Medium"; // High / Medium / Low
    public string TimestampDisplay => Timestamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
}
