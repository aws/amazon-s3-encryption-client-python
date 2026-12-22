using NetV3TransitionServer.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddSingleton<IClientCacheService, ClientCacheService>();

// aws-crypto-tools-commons' orchestrator passes the port as the first argument.
var port = args.Length > 0 ? int.Parse(args[0]) : 8100;

builder.WebHost.UseUrls($"http://localhost:{port}");

var app = builder.Build();

app.MapControllers();

Console.WriteLine($"Starting server on port {port}");
app.Run();
