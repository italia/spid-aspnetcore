using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using SPID.AspNetCore.Authentication.Models;
using SPID.AspNetCore.Authentication.Models.ServiceProviders;
using System.Linq;
using System.Threading.Tasks;

namespace SPID.AspNetCore.Authentication.Extensions
{
    internal class SpidSPMetadataMiddleware
    {
        private readonly RequestDelegate _next;

        public SpidSPMetadataMiddleware(RequestDelegate next)
        {
            _next = next;
        }

        public async Task Invoke(HttpContext context, IOptionsSnapshot<SpidOptions> options, IServiceProvidersFactory serviceProvidersFactory)
        {
            // Only the requests for the metadata endpoints need the service providers: skip the others
            // (the factory can be expensive, e.g. database access) and do not modify the list held by the options.
            if (!context.Request.Path.StartsWithSegments(options.Value.ServiceProvidersMetadataEndpointsBasePath, System.StringComparison.OrdinalIgnoreCase))
            {
                await _next(context);
                return;
            }

            var serviceProviders = new System.Collections.Generic.List<ServiceProvider>(options.Value.ServiceProviders);

            serviceProviders.AddRange(await serviceProvidersFactory.GetServiceProviders());

            var serviceProvider = serviceProviders.FirstOrDefault(m =>
                context.Request.Path.Equals($"{options.Value.ServiceProvidersMetadataEndpointsBasePath}/{m.FileName}", System.StringComparison.OrdinalIgnoreCase));
            if (serviceProvider is not null)
            {
                var (result, contentType) = serviceProvider.Serialize();
                context.Response.ContentType = contentType ?? "application/xml; charset=UTF-8";
                await context.Response.WriteAsync(result);
                await context.Response.Body.FlushAsync();
                return;
            }

            await _next(context);
        }
    }
}
