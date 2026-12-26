using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

namespace ADBspector.Core;

internal static class ApkStaticAnalyzer
{
    private const int MaxArchiveEntries = 20_000;
    private const long MaxTotalUncompressedBytes = 512L * 1024 * 1024;
    private const int MaxManifestBytes = 2 * 1024 * 1024;
    private const int MaxDexBytes = 64 * 1024 * 1024;
    private const int MaxNativeBytes = 32 * 1024 * 1024;
    private const int MaxResourceScanBytes = 5 * 1024 * 1024;
    private const long MaxTotalTextScanBytes = 32L * 1024 * 1024;
    private static readonly Regex DomainRegex = new(@"(?i)\b(?:https?://)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b", RegexOptions.Compiled);
    private static readonly Regex UrlRegex = new("(?i)https?://[^\\s\"'<>\\\\]+", RegexOptions.Compiled);

    internal sealed class Result
    {
        public bool Succeeded { get; set; }
        public string? ManifestPackageName { get; set; }
        public int? TargetSdkVersion { get; set; }
        public bool? IsDebuggable { get; set; }
        public bool? UsesCleartextTraffic { get; set; }
        public int DexFilesAnalyzed { get; set; }
        public int NativeLibrariesAnalyzed { get; set; }
        public int ExportedComponentCount { get; set; }
        public int UnprotectedExportedComponentCount { get; set; }
        public List<string> RequestedPermissions { get; } = new();
        public List<string> Domains { get; } = new();
        public List<StaticAnalysisSignal> Signals { get; } = new();
        public List<string> Notes { get; } = new();
    }

    public static Result Analyze(Stream apkStream)
    {
        ArgumentNullException.ThrowIfNull(apkStream);
        var result = new Result();
        using var archive = new ZipArchive(apkStream, ZipArchiveMode.Read, leaveOpen: true);
        if (archive.Entries.Count > MaxArchiveEntries)
            throw new InvalidDataException("APK contains too many ZIP entries for safe analysis.");

        long totalUncompressed = 0;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            totalUncompressed = checked(totalUncompressed + entry.Length);
            if (totalUncompressed > MaxTotalUncompressedBytes)
                throw new InvalidDataException("APK exceeds the configured uncompressed-size limit.");
        }

        ZipArchiveEntry manifest = archive.GetEntry("AndroidManifest.xml")
            ?? throw new InvalidDataException("APK has no AndroidManifest.xml.");
        byte[] manifestBytes = ReadBounded(manifest, MaxManifestBytes);
        ManifestData parsedManifest = ParseManifest(manifestBytes);
        result.ManifestPackageName = parsedManifest.PackageName;
        result.TargetSdkVersion = parsedManifest.TargetSdkVersion;
        result.IsDebuggable = parsedManifest.IsDebuggable;
        result.UsesCleartextTraffic = parsedManifest.UsesCleartextTraffic;
        result.ExportedComponentCount = parsedManifest.ExportedComponentCount;
        result.UnprotectedExportedComponentCount = parsedManifest.UnprotectedExportedComponentCount;
        result.RequestedPermissions.AddRange(parsedManifest.Permissions);
        result.Succeeded = true;

        var strings = new List<string>();
        long scannedTextBytes = 0;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string name = entry.FullName;
            bool isDex = Regex.IsMatch(name, @"^classes(?:[2-9]|[1-9][0-9]+)?\.dex$", RegexOptions.IgnoreCase);
            bool isNative = name.StartsWith("lib/", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".so", StringComparison.OrdinalIgnoreCase);
            bool isTextResource = !isDex && !isNative &&
                (name.StartsWith("assets/", StringComparison.OrdinalIgnoreCase) || name.StartsWith("res/raw/", StringComparison.OrdinalIgnoreCase)) &&
                entry.Length <= MaxResourceScanBytes;
            if (!isDex && !isNative && !isTextResource) continue;

            int maxBytes = isDex ? MaxDexBytes : isNative ? MaxNativeBytes : MaxResourceScanBytes;
            if (entry.Length > maxBytes)
            {
                result.Succeeded = false;
                result.Notes.Add($"Static analysis skipped oversized payload: {SafeEntryName(name)}.");
                continue;
            }
            if (scannedTextBytes + entry.Length > MaxTotalTextScanBytes)
            {
                result.Succeeded = false;
                result.Notes.Add("Static text extraction stopped at the configured aggregate-size limit.");
                break;
            }

            try
            {
                byte[] bytes = ReadBounded(entry, maxBytes);
                scannedTextBytes += bytes.Length;
                if (isDex)
                {
                    strings.AddRange(ReadDexStrings(bytes));
                    result.DexFilesAnalyzed++;
                }
                else if (isNative)
                {
                    strings.AddRange(ReadPrintableAsciiStrings(bytes));
                    result.NativeLibrariesAnalyzed++;
                }
                else
                {
                    strings.AddRange(ReadPrintableAsciiStrings(bytes));
                    strings.AddRange(ReadUtf8Text(bytes));
                }
            }
            catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or OverflowException or ArgumentOutOfRangeException)
            {
                result.Succeeded = false;
                result.Notes.Add($"Static analysis could not parse payload: {SafeEntryName(name)}.");
            }
        }

        ExtractDomains(strings, result.Domains);
        DetectStaticSignals(strings, result.Signals);
        if (parsedManifest.IsDebuggable == true)
            AddSignal(result.Signals, "debuggable-build", "Manifest declares android:debuggable=true.");
        if (parsedManifest.UsesCleartextTraffic == true)
            AddSignal(result.Signals, "cleartext-traffic-enabled", "Manifest explicitly enables cleartext network traffic.");
        if (parsedManifest.UnprotectedExportedComponentCount > 0)
            AddSignal(result.Signals, "exported-unprotected-components",
                $"Manifest declares {parsedManifest.UnprotectedExportedComponentCount} exported component(s) without an explicit permission; exported components can be intentional and require contextual review.");
        if (result.Domains.Count > 0)
            AddSignal(result.Signals, "network-endpoints-observed",
                $"Static strings contain {result.Domains.Count} distinct domain(s); a literal does not prove the app contacts it.");

        return result;
    }

    private static ManifestData ParseManifest(byte[] bytes)
    {
        if (bytes.Length >= 2 && bytes[0] == (byte)'<')
            return ParseTextManifest(bytes);

        var strings = new List<string>();
        string? packageName = null;
        int? targetSdk = null;
        bool? debuggable = null;
        bool? cleartext = null;
        var permissions = new HashSet<string>(StringComparer.Ordinal);
        int exported = 0, unprotectedExported = 0;
        int offset = 0;
        while (offset + 8 <= bytes.Length)
        {
            ushort type = U16(bytes, offset);
            ushort headerSize = U16(bytes, offset + 2);
            uint chunkSizeValue = U32(bytes, offset + 4);
            if (headerSize < 8 || chunkSizeValue < headerSize || chunkSizeValue > bytes.Length - offset)
                throw new InvalidDataException("Malformed Android binary XML chunk.");
            int chunkSize = checked((int)chunkSizeValue);
            if (type == 0x0001)
            {
                strings = ParseStringPool(bytes, offset, headerSize, chunkSize);
            }
            else if (type == 0x0102 && strings.Count > 0)
            {
                if (chunkSize < 36) throw new InvalidDataException("Malformed Android XML start-element chunk.");
                uint nameIndex = U32(bytes, offset + 20);
                string element = PoolString(strings, nameIndex);
                ushort attributeStart = U16(bytes, offset + 24);
                ushort attributeSize = U16(bytes, offset + 26);
                ushort attributeCount = U16(bytes, offset + 28);
                if (attributeSize < 20) throw new InvalidDataException("Malformed Android XML attribute record.");
                int attributesOffset = checked(offset + 16 + attributeStart);
                if (attributesOffset < offset || (long)attributesOffset + (long)attributeSize * attributeCount > offset + chunkSize)
                    throw new InvalidDataException("Android XML attributes exceed their chunk bounds.");
                var attributes = new Dictionary<string, string>(StringComparer.Ordinal);
                for (int i = 0; i < attributeCount; i++)
                {
                    int attr = checked(attributesOffset + i * attributeSize);
                    string attrName = PoolString(strings, U32(bytes, attr + 4));
                    uint rawIndex = U32(bytes, attr + 8);
                    byte valueType = bytes[attr + 15];
                    uint valueData = U32(bytes, attr + 16);
                    string value = rawIndex != uint.MaxValue
                        ? PoolString(strings, rawIndex)
                        : DecodeTypedValue(strings, valueType, valueData);
                    attributes[attrName] = value;
                }

                switch (element)
                {
                    case "manifest":
                        packageName = attributes.GetValueOrDefault("package");
                        break;
                    case "uses-permission":
                    case "uses-permission-sdk-23":
                    case "uses-permission-sdk-m":
                        if (attributes.TryGetValue("name", out string? permission) && !string.IsNullOrWhiteSpace(permission))
                            permissions.Add(permission);
                        break;
                    case "uses-sdk":
                        if (attributes.TryGetValue("targetSdkVersion", out string? target) &&
                            int.TryParse(target, out int sdk)) targetSdk = sdk;
                        break;
                    case "application":
                        if (attributes.TryGetValue("debuggable", out string? debug)) debuggable = ParseBoolean(debug);
                        if (attributes.TryGetValue("usesCleartextTraffic", out string? clear)) cleartext = ParseBoolean(clear);
                        break;
                    case "activity":
                    case "activity-alias":
                    case "service":
                    case "receiver":
                    case "provider":
                        if (attributes.TryGetValue("exported", out string? exp) && ParseBoolean(exp) == true)
                        {
                            exported++;
                            if (!attributes.TryGetValue("permission", out string? permissionValue) || string.IsNullOrWhiteSpace(permissionValue))
                                unprotectedExported++;
                        }
                        break;
                }
            }
            offset = checked(offset + chunkSize);
        }
        if (strings.Count == 0 || string.IsNullOrWhiteSpace(packageName))
            throw new InvalidDataException("Android binary manifest string pool or package name was not parsed.");
        return new ManifestData(packageName, targetSdk, debuggable, cleartext, permissions.Order(StringComparer.Ordinal).ToList(), exported, unprotectedExported);
    }

    private static ManifestData ParseTextManifest(byte[] bytes)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxManifestBytes };
        using var stream = new MemoryStream(bytes, writable: false);
        using XmlReader reader = XmlReader.Create(stream, settings);
        XDocument document = XDocument.Load(reader);
        XElement root = document.Root ?? throw new InvalidDataException("Manifest XML has no root element.");
        XNamespace android = "http://schemas.android.com/apk/res/android";
        var permissions = root.Elements().Where(e => e.Name.LocalName.StartsWith("uses-permission", StringComparison.Ordinal))
            .Select(e => (string?)e.Attribute(android + "name")).Where(p => !string.IsNullOrWhiteSpace(p))!.Cast<string>()
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        XElement? application = root.Element("application");
        bool? debug = ParseBoolean((string?)application?.Attribute(android + "debuggable"));
        bool? cleartext = ParseBoolean((string?)application?.Attribute(android + "usesCleartextTraffic"));
        int exported = 0, unprotected = 0;
        if (application is not null)
        {
            foreach (XElement component in application.Elements().Where(e => e.Name.LocalName is "activity" or "activity-alias" or "service" or "receiver" or "provider"))
            {
                if (ParseBoolean((string?)component.Attribute(android + "exported")) != true) continue;
                exported++;
                if (string.IsNullOrWhiteSpace((string?)component.Attribute(android + "permission"))) unprotected++;
            }
        }
        int? target = int.TryParse((string?)root.Element("uses-sdk")?.Attribute(android + "targetSdkVersion"), out int sdk) ? sdk : null;
        return new ManifestData((string?)root.Attribute("package"), target, debug, cleartext, permissions, exported, unprotected);
    }

    private static List<string> ParseStringPool(byte[] bytes, int offset, ushort headerSize, int chunkSize)
    {
        if (headerSize < 28 || chunkSize < headerSize) throw new InvalidDataException("Malformed Android XML string pool.");
        uint stringCountValue = U32(bytes, offset + 8);
        uint styleCount = U32(bytes, offset + 12);
        uint flags = U32(bytes, offset + 16);
        uint stringsStart = U32(bytes, offset + 20);
        if (stringCountValue > 1_000_000) throw new InvalidDataException("Android XML string pool is too large.");
        int stringCount = checked((int)stringCountValue);
        long offsetsEnd = (long)offset + headerSize + (long)(stringCountValue + styleCount) * 4;
        if (offsetsEnd > offset + chunkSize || stringsStart >= chunkSize)
            throw new InvalidDataException("Android XML string pool offsets are out of bounds.");
        var result = new List<string>(stringCount);
        bool utf8 = (flags & 0x100) != 0;
        for (int i = 0; i < stringCount; i++)
        {
            uint relative = U32(bytes, checked(offset + (int)headerSize + i * 4));
            int cursor = checked(offset + (int)stringsStart + (int)relative);
            int chunkEnd = offset + chunkSize;
            if (cursor < offset || cursor >= chunkEnd) throw new InvalidDataException("Android XML string is out of bounds.");
            if (utf8)
            {
                _ = ReadLength8(bytes, ref cursor, chunkEnd);
                int byteLength = ReadLength8(bytes, ref cursor, chunkEnd);
                if (byteLength < 0 || (long)cursor + byteLength >= chunkEnd) throw new InvalidDataException("Malformed UTF-8 string in Android XML.");
                result.Add(Encoding.UTF8.GetString(bytes, cursor, byteLength));
            }
            else
            {
                int charLength = ReadLength16(bytes, ref cursor, chunkEnd);
                int byteLength = checked(charLength * 2);
                if (charLength < 0 || (long)cursor + byteLength + 2 > chunkEnd) throw new InvalidDataException("Malformed UTF-16 string in Android XML.");
                result.Add(Encoding.Unicode.GetString(bytes, cursor, byteLength));
            }
        }
        return result;
    }

    private static List<string> ReadDexStrings(byte[] bytes)
    {
        if (bytes.Length < 112 || !bytes.AsSpan(0, 4).SequenceEqual("dex\n"u8))
            throw new InvalidDataException("Invalid or truncated DEX header.");
        uint fileSize = U32(bytes, 32);
        uint headerSize = U32(bytes, 36);
        uint endian = U32(bytes, 40);
        uint count = U32(bytes, 56);
        uint stringIdsOffset = U32(bytes, 60);
        if (fileSize > bytes.Length || fileSize < 112 || headerSize < 112 || endian != 0x12345678 || count > 2_000_000 ||
            (ulong)stringIdsOffset + (ulong)count * 4 > fileSize)
            throw new InvalidDataException("DEX header or string table is out of bounds.");

        var result = new List<string>(checked((int)count));
        for (uint i = 0; i < count; i++)
        {
            uint stringOffset = U32(bytes, checked((int)(stringIdsOffset + i * 4)));
            if (stringOffset >= fileSize) throw new InvalidDataException("DEX string data offset is out of bounds.");
            int cursor = checked((int)stringOffset);
            _ = ReadUleb128(bytes, ref cursor, checked((int)fileSize));
            int end = cursor;
            int maxEnd = Math.Min(checked((int)fileSize), cursor + 1_000_000);
            while (end < maxEnd && bytes[end] != 0) end++;
            if (end >= maxEnd) throw new InvalidDataException("DEX string is unterminated or too large.");
            result.Add(Encoding.UTF8.GetString(bytes, cursor, end - cursor));
        }
        return result;
    }

    private static List<string> ReadPrintableAsciiStrings(byte[] bytes)
    {
        var result = new List<string>();
        int start = -1;
        for (int i = 0; i <= bytes.Length; i++)
        {
            bool printable = i < bytes.Length && bytes[i] is >= 0x20 and <= 0x7e;
            if (printable && start < 0) start = i;
            else if (!printable && start >= 0)
            {
                if (i - start >= 5) result.Add(Encoding.ASCII.GetString(bytes, start, i - start));
                start = -1;
            }
        }
        return result;
    }

    private static IEnumerable<string> ReadUtf8Text(byte[] bytes)
    {
        string decoded = Encoding.UTF8.GetString(bytes);
        return decoded.Split('\0', StringSplitOptions.RemoveEmptyEntries).Where(s => s.Length >= 5);
    }

    private static void DetectStaticSignals(IReadOnlyCollection<string> strings, List<StaticAnalysisSignal> signals)
    {
        bool Has(params string[] needles) => strings.Any(value => needles.Any(needle => value.Contains(needle, StringComparison.OrdinalIgnoreCase)));
        if (Has("Landroid/telephony/SmsManager;->sendTextMessage", "Landroid/telephony/SmsManager;->sendMultipartTextMessage", "sendTextMessage"))
            AddSignal(signals, "sms-sending-api", "DEX/native strings reference SMS-sending APIs. References alone do not show that the code is reachable or used.");
        if (Has("Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;", "DexClassLoader", "InMemoryDexClassLoader"))
            AddSignal(signals, "dynamic-code-loading", "DEX/native strings reference dynamic DEX loading. This can be used for plugins or updates as well as concealment.");
        if (Has("Ljava/lang/Runtime;->exec", "java/lang/Runtime", "ProcessBuilder"))
            AddSignal(signals, "process-execution-api", "DEX/native strings reference process-execution APIs; Android restrictions and runtime reachability are not established by static strings.");
        if (Has("TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "WindowManager$LayoutParams"))
            AddSignal(signals, "overlay-api-reference", "DEX/native strings reference overlay window APIs; the app's runtime permission state is collected separately.");
        if (Has("Landroid/app/admin/DevicePolicyManager;", "DevicePolicyManager"))
            AddSignal(signals, "device-admin-api-reference", "DEX/native strings reference device-administration APIs, which may be legitimate enterprise functionality.");
        if (Has("setWebContentsDebuggingEnabled"))
            AddSignal(signals, "webview-debugging-api", "DEX/native strings reference WebView remote-debugging configuration.");
    }

    private static void ExtractDomains(IEnumerable<string> strings, List<string> output)
    {
        var domains = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string text in strings)
        {
            foreach (Match match in DomainRegex.Matches(text))
            {
                string host = match.Groups[1].Value.TrimEnd('.').ToLowerInvariant();
                if (host.Contains("..", StringComparison.Ordinal) || host.Length > 253 ||
                    host.EndsWith(".local", StringComparison.Ordinal) || host.EndsWith(".localhost", StringComparison.Ordinal)) continue;
                domains.Add(host);
            }
            foreach (Match match in UrlRegex.Matches(text))
            {
                if (Uri.TryCreate(match.Value.TrimEnd('.', ',', ';', ')', ']'), UriKind.Absolute, out Uri? uri) &&
                    !string.IsNullOrWhiteSpace(uri.Host)) domains.Add(uri.IdnHost.ToLowerInvariant());
            }
        }
        output.AddRange(domains);
    }

    private static byte[] ReadBounded(ZipArchiveEntry entry, int maxBytes)
    {
        if (entry.Length < 0 || entry.Length > maxBytes) throw new InvalidDataException("APK entry exceeds size limit.");
        using Stream source = entry.Open();
        using var destination = new MemoryStream((int)entry.Length);
        byte[] buffer = new byte[81920];
        int read;
        while ((read = source.Read(buffer, 0, buffer.Length)) != 0)
        {
            if (destination.Length + read > maxBytes) throw new InvalidDataException("APK entry exceeds size limit while decompressing.");
            destination.Write(buffer, 0, read);
        }
        return destination.ToArray();
    }

    private static void AddSignal(List<StaticAnalysisSignal> signals, string id, string evidence)
    {
        if (!signals.Any(s => s.Id.Equals(id, StringComparison.Ordinal)))
            signals.Add(new StaticAnalysisSignal { Id = id, Evidence = evidence });
    }

    private static string DecodeTypedValue(IReadOnlyList<string> strings, byte type, uint value) => type switch
    {
        0x03 => PoolString(strings, value),
        0x12 => value == 0 ? "false" : "true",
        0x10 => value.ToString(System.Globalization.CultureInfo.InvariantCulture),
        0x11 => "0x" + value.ToString("x", System.Globalization.CultureInfo.InvariantCulture),
        _ => value.ToString(System.Globalization.CultureInfo.InvariantCulture)
    };

    private static bool? ParseBoolean(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "true" or "1" => true,
        "false" or "0" => false,
        _ => null
    };

    private static string PoolString(IReadOnlyList<string> strings, uint index) =>
        index < strings.Count ? strings[checked((int)index)] : throw new InvalidDataException("Android XML string index is out of range.");

    private static int ReadLength8(byte[] bytes, ref int cursor, int limit)
    {
        if (cursor >= limit) throw new InvalidDataException("Truncated Android XML string length.");
        int first = bytes[cursor++];
        if ((first & 0x80) == 0) return first;
        if (cursor >= limit) throw new InvalidDataException("Truncated Android XML string length.");
        return ((first & 0x7f) << 8) | bytes[cursor++];
    }

    private static int ReadLength16(byte[] bytes, ref int cursor, int limit)
    {
        int first = ReadCheckedU16(bytes, ref cursor, limit);
        if ((first & 0x8000) == 0) return first;
        int second = ReadCheckedU16(bytes, ref cursor, limit);
        return ((first & 0x7fff) << 16) | second;
    }

    private static int ReadCheckedU16(byte[] bytes, ref int cursor, int limit)
    {
        if (cursor + 2 > limit) throw new InvalidDataException("Truncated Android XML string length.");
        ushort result = U16(bytes, cursor);
        cursor += 2;
        return result;
    }

    private static int ReadUleb128(byte[] bytes, ref int cursor, int limit)
    {
        int result = 0;
        for (int shift = 0; shift < 35; shift += 7)
        {
            if (cursor >= limit) throw new InvalidDataException("Truncated DEX ULEB128 value.");
            byte value = bytes[cursor++];
            result |= (value & 0x7f) << shift;
            if ((value & 0x80) == 0) return result;
        }
        throw new InvalidDataException("Invalid DEX ULEB128 value.");
    }

    private static ushort U16(byte[] bytes, int offset) => BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(offset, 2));
    private static uint U32(byte[] bytes, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset, 4));

    private static string SafeEntryName(string name) => name.Length <= 96 ? name : name[..96];

    private sealed record ManifestData(
        string? PackageName,
        int? TargetSdkVersion,
        bool? IsDebuggable,
        bool? UsesCleartextTraffic,
        List<string> Permissions,
        int ExportedComponentCount,
        int UnprotectedExportedComponentCount);
}