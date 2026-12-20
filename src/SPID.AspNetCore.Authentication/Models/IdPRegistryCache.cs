using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace SPID.AspNetCore.Authentication.Models
{
    /// <summary>
    /// Where and how the identity providers of a registry are read.
    /// </summary>
    /// <param name="Url">The registry URL, which identifies the cache entry.</param>
    /// <param name="Duration">How long a downloaded list is considered up to date.</param>
    /// <param name="FilePath">Optional path of the offline file.</param>
    /// <param name="Download">Downloads the registry content.</param>
    /// <param name="Parse">Converts the registry content into providers.</param>
    internal sealed record RegistrySource(
        string Url,
        TimeSpan Duration,
        string FilePath,
        Func<CancellationToken, Task<string>> Download,
        Func<string, List<IdentityProvider>> Parse);

    /// <summary>
    /// Process-wide cache of the identity providers published by an IdP registry, with one entry for each registry URL.
    /// It is shared by the handler and by the tag helper, whichever options instance they use.
    /// </summary>
    /// <remarks>
    /// <para>The lists are refreshed ahead of their expiry by <see cref="IdPRegistryRefreshService"/>; when the service is not running,
    /// or nothing is available yet, the first request that needs a list downloads it.</para>
    /// <para>When the registry cannot be downloaded the last valid list is used, and a new download is attempted after <see cref="RetryDelay"/>.</para>
    /// <para>The optional offline file is protected with ASP.NET Core Data Protection. It is read at the first use, so that no download is
    /// needed before answering, and it is checked against the registry by the first download.</para>
    /// </remarks>
    internal sealed class IdPRegistryCache
    {
        /// <summary>Minimum time between two download attempts after a failure.</summary>
        internal static readonly TimeSpan RetryDelay = TimeSpan.FromMinutes(1);

        /// <summary>Timeout of a refresh when a previous list is available, so that a slow registry does not hold the requests.</summary>
        internal static readonly TimeSpan RefreshTimeout = TimeSpan.FromSeconds(10);

        /// <summary>The refresh starts when this fraction of the cache duration has passed.</summary>
        internal const double RefreshFraction = 0.8;

        /// <summary>Lower bound of the time between two scheduled refreshes.</summary>
        internal static readonly TimeSpan MinRefreshInterval = TimeSpan.FromSeconds(30);

        private const long MaxFileSize = 16 * 1024 * 1024;
        private const string ProtectionPurpose = "SPID.AspNetCore.Authentication.IdPRegistryCache.v1";

        private sealed record Snapshot(List<IdentityProvider> Providers, DateTimeOffset ValidUntil, bool FromFile);

        private sealed record FileEnvelope(DateTimeOffset WrittenAt, string Registry);

        private sealed class EmptyRegistryException() : Exception("The identity provider registry is empty.");

        private sealed class Entry
        {
            public readonly SemaphoreSlim Lock = new(1, 1);
            public volatile Snapshot Current;
            public volatile RegistrySource Source;
            public DateTimeOffset NextAttempt;
            public Exception LastError;
            public bool FileChecked;
            public long RefreshAtTicks;
            public long LastRequestedTicks;
        }

        private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);
        private readonly ILogger<IdPRegistryCache> _logger;
        private readonly TimeProvider _time;
        private readonly IDataProtectionProvider _dataProtection;
        private int _warnedNoProtection;
        private int _backgroundRefreshActive;

        /// <summary>
        /// Whether <see cref="IdPRegistryRefreshService"/> is running. When it is, the requests never wait for the registry as long as a
        /// list is available, even an expired one: only the service refreshes it.
        /// </summary>
        public bool BackgroundRefreshActive
        {
            get => Volatile.Read(ref _backgroundRefreshActive) == 1;
            set => Volatile.Write(ref _backgroundRefreshActive, value ? 1 : 0);
        }

        public IdPRegistryCache(ILogger<IdPRegistryCache> logger = null, TimeProvider timeProvider = null, IDataProtectionProvider dataProtection = null)
        {
            _logger = logger;
            _time = timeProvider ?? TimeProvider.System;
            _dataProtection = dataProtection;
        }

        /// <summary>
        /// Makes the refresh service maintain the list of the registry, without waiting for a request.
        /// </summary>
        public void Register(RegistrySource source)
        {
            var entry = Touch(source);
            // The first refresh, which also checks the offline file against the registry, is due immediately
            Interlocked.CompareExchange(ref entry.RefreshAtTicks, _time.GetUtcNow().UtcTicks, 0);
        }

        /// <summary>
        /// Gets the providers of the registry, downloading them only when the cached list has expired.
        /// </summary>
        public async Task<List<IdentityProvider>> GetAsync(RegistrySource source, CancellationToken cancellationToken)
        {
            var entry = Touch(source);

            var snapshot = entry.Current;
            if (snapshot != null && _time.GetUtcNow() < snapshot.ValidUntil)
            {
                return snapshot.Providers;
            }

            if (snapshot != null && BackgroundRefreshActive && source.Duration > TimeSpan.Zero)
            {
                // The list is expired but the service is about to replace it (or is retrying after a failure): the request does not wait
                return snapshot.Providers;
            }

            await entry.Lock.WaitAsync(cancellationToken);
            try
            {
                var now = _time.GetUtcNow();
                snapshot = entry.Current;
                if (snapshot != null && now < snapshot.ValidUntil)
                {
                    // Another request has already refreshed the list while this one was waiting
                    return snapshot.Providers;
                }

                if (snapshot == null && await TryLoadFileAsync(entry, source, now))
                {
                    // The offline file gives the list without waiting for the registry: it is checked by the next refresh
                    return entry.Current.Providers;
                }

                snapshot = entry.Current;
                if (now < entry.NextAttempt)
                {
                    if (snapshot != null)
                    {
                        return snapshot.Providers;
                    }
                    throw new InvalidOperationException(
                        "The identity provider registry is not available and no previous list can be used. A new attempt will be made shortly.",
                        entry.LastError);
                }

                return await DownloadAsync(entry, source, snapshot, cancellationToken);
            }
            finally
            {
                entry.Lock.Release();
            }
        }

        /// <summary>
        /// Refreshes the lists that are due. Failures are logged and retried, they are not thrown.
        /// </summary>
        public async Task RefreshDueAsync(CancellationToken cancellationToken)
        {
            foreach (var entry in _entries.Values)
            {
                var source = entry.Source;
                var now = _time.GetUtcNow();
                var due = Volatile.Read(ref entry.RefreshAtTicks);
                if (source == null || due == 0 || now.UtcTicks < due || IsIdle(entry, source, now))
                {
                    continue;
                }

                await entry.Lock.WaitAsync(cancellationToken);
                try
                {
                    now = _time.GetUtcNow();
                    if (now.UtcTicks < Volatile.Read(ref entry.RefreshAtTicks))
                    {
                        // A request has already refreshed the list while this one was waiting
                        continue;
                    }

                    if (entry.Current == null)
                    {
                        await TryLoadFileAsync(entry, source, now);
                    }
                    await DownloadAsync(entry, source, entry.Current, cancellationToken);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    // Already logged, and scheduled again by the download
                }
                finally
                {
                    entry.Lock.Release();
                }
            }
        }

        private Entry Touch(RegistrySource source)
        {
            var entry = _entries.GetOrAdd(source.Url ?? string.Empty, static _ => new Entry());
            entry.Source = source;
            Volatile.Write(ref entry.LastRequestedTicks, _time.GetUtcNow().UtcTicks);
            return entry;
        }

        // A registry that nobody asks for any more (for example after a change of the configuration) is not kept up to date
        private bool IsIdle(Entry entry, RegistrySource source, DateTimeOffset now)
        {
            var idleAfter = TimeSpan.FromTicks(Math.Max(source.Duration.Ticks * 3, TimeSpan.FromHours(1).Ticks));
            return now.UtcTicks - Volatile.Read(ref entry.LastRequestedTicks) > idleAfter.Ticks;
        }

        // To be called with the lock of the entry
        private async Task<List<IdentityProvider>> DownloadAsync(Entry entry, RegistrySource source, Snapshot snapshot, CancellationToken cancellationToken)
        {
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                if (snapshot != null)
                {
                    timeout.CancelAfter(RefreshTimeout);
                }

                var content = await source.Download(timeout.Token);
                var providers = source.Parse(content);
                if (providers.Count == 0)
                {
                    // An empty registry never replaces a valid list
                    throw new EmptyRegistryException();
                }

                if (snapshot is { FromFile: true } && !SameProviders(snapshot.Providers, providers))
                {
                    _logger?.LogWarning("The offline identity providers file {Path} did not match the registry {RegistryUrl}: the list of the registry is used and the file is replaced", source.FilePath, source.Url);
                }

                var now = _time.GetUtcNow();
                entry.Current = new Snapshot(providers, now + source.Duration, false);
                entry.NextAttempt = default;
                entry.LastError = null;
                ScheduleRefresh(entry, source, now);
                await TryWriteFileAsync(source, content, now);
                return providers;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                var now = _time.GetUtcNow();
                entry.NextAttempt = now + RetryDelay;
                entry.LastError = ex;
                Volatile.Write(ref entry.RefreshAtTicks, entry.NextAttempt.UtcTicks);

                if (snapshot != null)
                {
                    _logger?.LogWarning(ex, "Unable to refresh the identity providers from {RegistryUrl}: the last valid list is used", source.Url);
                    return snapshot.Providers;
                }

                if (ex is EmptyRegistryException)
                {
                    // Nothing better is available: as before, only the configured providers are used
                    var empty = new List<IdentityProvider>();
                    entry.Current = new Snapshot(empty, now + RetryDelay, false);
                    return empty;
                }

                _logger?.LogWarning(ex, "Unable to download the identity providers from {RegistryUrl} and no previous list is available", source.Url);
                throw;
            }
        }

        private static void ScheduleRefresh(Entry entry, RegistrySource source, DateTimeOffset now)
        {
            if (source.Duration <= TimeSpan.Zero)
            {
                // Nothing is kept in the cache: the refresh happens when a request needs the list
                Volatile.Write(ref entry.RefreshAtTicks, long.MaxValue);
                return;
            }

            // A little jitter, so that the instances of an application do not all ask the registry at the same time
            var jitter = 0.9 + Random.Shared.NextDouble() * 0.2;
            var interval = TimeSpan.FromTicks((long)(source.Duration.Ticks * RefreshFraction * jitter));
            if (interval < MinRefreshInterval)
            {
                interval = MinRefreshInterval;
            }
            Volatile.Write(ref entry.RefreshAtTicks, (now + interval).UtcTicks);
        }

        // To be called with the lock of the entry
        private async Task<bool> TryLoadFileAsync(Entry entry, RegistrySource source, DateTimeOffset now)
        {
            if (entry.FileChecked)
            {
                return false;
            }
            entry.FileChecked = true;

            var fromFile = await TryReadFileAsync(source, now);
            if (fromFile == null)
            {
                return false;
            }

            entry.Current = new Snapshot(fromFile.Value.Providers, fromFile.Value.WrittenAt + source.Duration, true);
            // The list of the file is checked against the registry as soon as possible
            Volatile.Write(ref entry.RefreshAtTicks, now.UtcTicks);
            return true;
        }

        private IDataProtector CreateProtector(RegistrySource source)
        {
            if (_dataProtection == null)
            {
                if (Interlocked.Exchange(ref _warnedNoProtection, 1) == 0)
                {
                    _logger?.LogWarning("The offline identity providers file {Path} is not used: it requires ASP.NET Core Data Protection", source.FilePath);
                }
                return null;
            }
            return _dataProtection.CreateProtector(ProtectionPurpose, source.Url ?? string.Empty);
        }

        private async Task TryWriteFileAsync(RegistrySource source, string registry, DateTimeOffset now)
        {
            if (string.IsNullOrWhiteSpace(source.FilePath))
            {
                return;
            }

            try
            {
                var protector = CreateProtector(source);
                if (protector == null)
                {
                    return;
                }

                // The file is authenticated and encrypted, and the time of the download is inside it: it cannot be edited or replaced with
                // another file without the keys of the application, and its age does not depend on the attributes of the file
                var content = protector.Protect(JsonSerializer.Serialize(new FileEnvelope(now, registry)));

                var fullPath = Path.GetFullPath(source.FilePath);
                Directory.CreateDirectory(Path.GetDirectoryName(fullPath));
                // Write to a temporary file and replace the target, so that a reader never sees a partial file
                var temporaryPath = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    await File.WriteAllTextAsync(temporaryPath, content, new UTF8Encoding(false));
                    File.Move(temporaryPath, fullPath, true);
                }
                finally
                {
                    if (File.Exists(temporaryPath))
                    {
                        File.Delete(temporaryPath);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Unable to write the offline identity providers file {Path}", source.FilePath);
            }
        }

        private async Task<(List<IdentityProvider> Providers, DateTimeOffset WrittenAt)?> TryReadFileAsync(RegistrySource source, DateTimeOffset now)
        {
            if (string.IsNullOrWhiteSpace(source.FilePath))
            {
                return null;
            }

            try
            {
                var info = new FileInfo(Path.GetFullPath(source.FilePath));
                if (!info.Exists)
                {
                    return null;
                }
                if (info.Length > MaxFileSize)
                {
                    _logger?.LogWarning("The offline identity providers file {Path} is too large and is ignored", source.FilePath);
                    return null;
                }

                var protector = CreateProtector(source);
                if (protector == null)
                {
                    return null;
                }

                string json;
                try
                {
                    json = protector.Unprotect(await File.ReadAllTextAsync(info.FullName));
                }
                catch (CryptographicException ex)
                {
                    _logger?.LogWarning(ex, "The offline identity providers file {Path} could not be authenticated (it was modified, or it was written with other Data Protection keys: the keys must be persisted and shared by all the instances) and is ignored", source.FilePath);
                    return null;
                }

                var envelope = JsonSerializer.Deserialize<FileEnvelope>(json);
                var providers = source.Parse(envelope.Registry);
                if (providers.Count == 0)
                {
                    return null;
                }
                // A time in the future (wrong clock) is treated as now
                return (providers, envelope.WrittenAt > now ? now : envelope.WrittenAt);
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Unable to read the offline identity providers file {Path}", source.FilePath);
                return null;
            }
        }

        private static bool SameProviders(List<IdentityProvider> first, List<IdentityProvider> second)
            => first.Count == second.Count
                && first.Select(Key).OrderBy(k => k, StringComparer.Ordinal).SequenceEqual(second.Select(Key).OrderBy(k => k, StringComparer.Ordinal), StringComparer.Ordinal);

        private static string Key(IdentityProvider p)
            => string.Join("|",
                p.EntityId, p.Name, p.OrganizationName, p.OrganizationDisplayName, p.OrganizationLogoUrl,
                p.SingleSignOnServiceUrlPost, p.SingleSignOutServiceUrlPost, p.SingleSignOnServiceUrlRedirect, p.SingleSignOutServiceUrlRedirect,
                string.Join(",", (p.X509SigningCertificates ?? []).OrderBy(c => c, StringComparer.Ordinal)));
    }
}
