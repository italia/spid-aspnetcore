using System.IO.Compression;
using System.Text;
using SPID.AspNetCore.Authentication.Tests.Infrastructure;

namespace SPID.AspNetCore.Authentication.Tests.Unit;

/// <summary>
/// The messages of the redirect binding are inflated before any validation: the decompressed size must be bounded.
/// </summary>
public class DecompressionLimitTests
{
    private static string Compress(string value)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.SmallestSize))
        {
            deflate.Write(Encoding.UTF8.GetBytes(value));
        }
        return Convert.ToBase64String(output.ToArray());
    }

    [Fact]
    public void Message_is_decompressed()
    {
        const string xml = "<samlp:Response>àèì</samlp:Response>";

        Assert.Equal(xml, SpidHandler.DecompressString(Compress(xml)));
    }

    [Fact]
    public void Message_with_the_maximum_size_is_accepted()
    {
        var xml = new string('A', SpidHandler.MaxDecompressedMessageSize);

        Assert.Equal(xml.Length, SpidHandler.DecompressString(Compress(xml)).Length);
    }

    [Fact]
    public void Decompression_bomb_is_rejected()
    {
        var bomb = Compress(new string('A', 8 * SpidHandler.MaxDecompressedMessageSize));

        // a few KB on the wire that would be inflated in several MB
        Assert.True(bomb.Length < 16 * 1024);
        Assert.Throws<InvalidDataException>(() => SpidHandler.DecompressString(bomb));
    }

    [Fact]
    public async Task Callback_rejects_the_decompression_bomb_without_signing_the_user_in()
    {
        await using var host = await SpidTestHost.StartAsync();
        var bomb = Compress(new string('A', 8 * SpidHandler.MaxDecompressedMessageSize));

        // the failure of the authentication is reported to the host or as an error response, never as a sign in
        await Record.ExceptionAsync(async () => await host.GetAsync($"/signin-spid?SAMLResponse={Uri.EscapeDataString(bomb)}&RelayState=x"));

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, (await host.GetAsync("/me")).StatusCode);
    }
}
