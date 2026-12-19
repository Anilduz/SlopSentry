using SlopSentry.Cli;

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

var app = new App(Console.In, Console.Out, Console.Error);
try
{
    return await app.RunAsync(args, cts.Token);
}
catch (OperationCanceledException)
{
    return 130;
}
