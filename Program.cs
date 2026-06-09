using System.Security.Cryptography;
using System.Text;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"));

var app = builder.Build();

const string ClearanceCookieName = "failedflare_clearance";
// In a real production environment, never hardcode this. Load it from environment variables.
const string ServerSecretKey = "SUPER_SECRET_MATH_KEY_8472947294"; 

// --- CRYPTOGRAPHY ENGINE ---
// Generates a token formatted as: "IP.ExpirationTime.Signature"
string GenerateSignedToken(string ip)
{
    var expiry = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds();
    var payload = $"{ip}.{expiry}";
    using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(ServerSecretKey));
    var signature = Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
    return $"{payload}.{signature}";
}

// Validates that the token wasn't tampered with and belongs to the correct IP
bool ValidateToken(string token, string currentIp)
{
    try
    {
        var parts = token.Split('.');
        if (parts.Length != 3) return false;
        
        var tokenIp = parts[0];
        var expiryStr = parts[1];
        var signature = parts[2];

        // 1. Check if the token belongs to the IP sending the request (prevents token sharing)
        if (tokenIp != currentIp) return false; 
        
        // 2. Check if the token has expired
        if (!long.TryParse(expiryStr, out var expiry) || DateTimeOffset.UtcNow.ToUnixTimeSeconds() > expiry) return false;

        // 3. Verify the mathematical signature
        var payload = $"{tokenIp}.{expiryStr}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(ServerSecretKey));
        var expectedSignature = Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
        
        return signature == expectedSignature;
    }
    catch { return false; }
}

// --- INTERCEPTION PIPELINE ---
app.Use(async (context, next) =>
{
    var clientIp = context.Connection.RemoteIpAddress?.ToString() ?? "Unknown IP";
    var path = context.Request.Path;

    // 1. Check if the user has a VALID, cryptographically signed cookie
    if (context.Request.Cookies.TryGetValue(ClearanceCookieName, out var token) && ValidateToken(token, clientIp))
    {
        Console.WriteLine($"[failedFlare ALLOWED] Valid HMAC token verified for IP: {clientIp}");
        await next();
        return;
    }

    // 2. Anti-Loop Protection
    // If the URL contains our special flag, it means they already ran the JS but the cookie didn't stick.
    if (context.Request.Query.ContainsKey("ff_challenge_done"))
    {
        Console.WriteLine($"[failedFlare BLOCKED] Cookie loop detected (Cookies disabled?) for IP: {clientIp}");
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.ContentType = "text/html; charset=utf-8";
        await context.Response.WriteAsync("<h1>Access Denied</h1><p>You must enable cookies to pass the failedFlare security check.</p>");
        return;
    }

    // 3. Serve Challenge Page with Dynamic Token
    Console.WriteLine($"[failedFlare CHALLENGE] Generating signed challenge for IP: {clientIp}");
    
    context.Response.StatusCode = StatusCodes.Status200OK;
    context.Response.ContentType = "text/html; charset=utf-8";

    // Generate a unique token specifically for this IP address
    var newToken = GenerateSignedToken(clientIp);

    // Build the reload URL to include our anti-loop flag
    var reloadUrl = context.Request.Path + context.Request.QueryString;
    reloadUrl += reloadUrl.Contains('?') ? "&ff_challenge_done=1" : "?ff_challenge_done=1";

    string challengeHtml = $@"
    <!DOCTYPE html>
    <html>
    <head><title>failedFlare Verification</title></head>
    <body style='font-family: sans-serif; text-align: center; padding-top: 150px;'>
        <h1>Verifying browser security...</h1>
        <script>
            (function() {{
                var target = 500000; var c = 0;
                for (var i = 0; i < target; i++) {{ c += Math.sin(i) * Math.cos(i); }}
                
                // Inject the mathematically signed token from the server
                document.cookie = '{ClearanceCookieName}={newToken}; path=/; max-age=3600; SameSite=Lax';
                
                // Reload the page with the anti-loop flag
                window.location.href = '{reloadUrl}';
            }})();
        </script>
    </body>
    </html>";

    await context.Response.WriteAsync(challengeHtml);
});

app.MapReverseProxy();

app.Run();