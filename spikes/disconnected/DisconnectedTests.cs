using System.Diagnostics;
using System.Text;

namespace dapps.core.tests.Integration;

// Optional fixture for a disposable checkout of packet-net/dapps (see README).
[Collection("net-sim AFSK 1200")]
[Trait("Category", "Integration")]
public sealed class DisconnectedTests(NetSimAfsk1200Fixture fixture, ITestOutputHelper output)
{
    [Fact(Timeout = 240000)]
    public async Task RecoverAfterLostReceipt()
    {
        const string app = "depot";
        var ct = TestContext.Current.CancellationToken;
        var path = Environment.GetEnvironmentVariable("MESHKEEP_TEST") ?? throw new InvalidOperationException("Set MESHKEEP_TEST");
        using var driver = Process.Start(new ProcessStartInfo(path, "--exact custody::packet_link --ignored --nocapture")
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, UseShellExecute = false
        })!;
        async Task<string> Read(string tag)
        {
            while (await driver.StandardOutput.ReadLineAsync(ct) is { } line)
                if (line.StartsWith("MK ", StringComparison.Ordinal))
                {
                    var parts = line.Split(' ');
                    Assert.Equal(tag, parts[1]);
                    return parts.Length == 3 ? parts[2] : "";
                }
            throw new InvalidOperationException("Missing driver response " + tag);
        }
        async Task Write(byte[] bytes) => await driver.StandardInput.WriteLineAsync(Convert.ToHexString(bytes));
        async Task Ack(DappsDaemon daemon, string id)
        {
            using var res = await daemon.Http.PostAsync($"AppApi/inbound/{app}/{id}/ack", null, ct);
            res.EnsureSuccessStatusCode();
        }
        try
        {
            // Local custody established, sender off, and receiver still off.
            var report = Convert.FromHexString(await Read("send"));
            await using (var a = await DappsDaemon.StartAsync("depotA", fixture.ApplCallA, fixture.NodeA,
                [new(fixture.ApplCallB, fixture.NodeA.BearerPort)], settings: null, ct))
            await using (var b = await DappsDaemon.StartAsync("depotB", fixture.ApplCallB, fixture.NodeB,
                [new(fixture.ApplCallA, fixture.NodeB.BearerPort)], settings: null, ct))
            {
                await using var log = await fixture.StartChannelLogAsync(ct);
                var start = DateTime.UtcNow;
                var timeout = TimeSpan.FromSeconds(90);
                await a.SubmitAsync(app, b.Callsign, report, ct);
                var inbound = Assert.Single(await b.WaitForInboundAsync(app, 1, timeout, ct));
                Assert.Equal(report, inbound.Payload);
                await Write(inbound.Payload);
                await Read("reopened");
                // Interrupt the consumer before it acknowledges the queue.
                // The same queue item must be available after depot restart.
                var retry = Assert.Single(await b.InboundAsync(app, ct));
                Assert.Equal(inbound.Id, retry.Id);
                await Write(retry.Payload);
                var receipt = Convert.FromHexString(await Read("committed"));
                await b.SubmitAsync(app, a.Callsign, receipt, ct);
                await Ack(b, retry.Id);
                var back = Assert.Single(await a.WaitForInboundAsync(app, 1, timeout, ct));
                Assert.Equal(receipt, back.Payload);
                await Write(back.Payload);
                await Read("confirmed");
                await Ack(a, back.Id);
                Assert.Empty(await b.InboundAsync(app, ct));
                Assert.Empty(await a.InboundAsync(app, ct));
                var end = DateTime.UtcNow;
                var traffic = log!.Summarise(start, end);
                output.WriteLine($"Record {report.Length} B, receipt {receipt.Length} B, elapsed {(end-start).TotalSeconds:F2}s, {traffic.Count} observed transmissions, {traffic.Airtime.TotalSeconds:F2}s airtime");
            }
            // No DAPPS daemon remains when the late receiver powers on.
            await Write(Encoding.ASCII.GetBytes("offline"));
            await Read("recovered");
            await driver.WaitForExitAsync(ct);
            Assert.Equal(0, driver.ExitCode);
        }
        finally
        {
            if (!driver.HasExited) driver.Kill(entireProcessTree: true);
        }
    }
}
