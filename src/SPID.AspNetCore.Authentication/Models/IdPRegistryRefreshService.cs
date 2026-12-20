using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace SPID.AspNetCore.Authentication.Models
{
    /// <summary>
    /// Keeps the lists of the identity providers up to date in the background, so that the requests read them from memory and
    /// do not wait for the registry. At startup it also checks the offline file, if any, against the registry.
    /// </summary>
    internal sealed class IdPRegistryRefreshService(
        IdPRegistryCache cache,
        IAuthenticationSchemeProvider schemes,
        IOptionsMonitor<SpidOptions> options,
        IHttpClientFactory httpClientFactory,
        TimeProvider timeProvider,
        ILogger<IdPRegistryRefreshService> logger) : BackgroundService
    {
        /// <summary>How often the service looks for lists to refresh.</summary>
        internal static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(5);

        /// <summary>Maximum random delay of the first pass, so that the instances that start together do not ask the registry together.</summary>
        internal static readonly TimeSpan StartupJitter = TimeSpan.FromSeconds(2);

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            // The startup of the application does not wait for the first download
            await Task.Yield();
            cache.BackgroundRefreshActive = true;
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(Random.Shared.NextDouble() * StartupJitter.TotalMilliseconds), timeProvider, stoppingToken);
                await RegisterConfiguredSchemesAsync();
                await cache.RefreshDueAsync(stoppingToken);

                using var timer = new PeriodicTimer(CheckInterval, timeProvider);
                while (await timer.WaitForNextTickAsync(stoppingToken))
                {
                    await cache.RefreshDueAsync(stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                // The application is stopping
            }
            catch (Exception ex)
            {
                // The requests still download the lists they need: the application must not stop for this
                logger.LogError(ex, "The refresh of the identity providers list stopped");
            }
            finally
            {
                cache.BackgroundRefreshActive = false;
            }
        }

        private async Task RegisterConfiguredSchemesAsync()
        {
            foreach (var scheme in await schemes.GetAllSchemesAsync())
            {
                if (scheme.HandlerType != typeof(SpidHandler))
                {
                    continue;
                }

                try
                {
                    var schemeOptions = options.Get(scheme.Name);
                    if (schemeOptions.CacheIdpMetadata)
                    {
                        cache.Register(schemeOptions.CreateRegistrySource(httpClientFactory));
                    }
                }
                catch (Exception ex)
                {
                    logger.LogWarning(ex, "Unable to read the options of the scheme {Scheme}: its identity providers are refreshed when requested", scheme.Name);
                }
            }
        }
    }
}
