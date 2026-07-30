using InsuranceVuln.Data;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddDbContext<AppDbContext>(opt =>
    opt.UseSqlite(builder.Configuration.GetConnectionString("Default") ?? "Data Source=./data/insurancevuln.db"));

// VULN (CWE-942): wildcard CORS combined with credentials allowed
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.SetIsOriginAllowed(_ => true) // effectively "*"
              .AllowAnyHeader()
              .AllowAnyMethod()
              .AllowCredentials();
    });
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    db.Database.EnsureCreated();
    SeedData.Seed(db);
}

// VULN (CWE-489): developer exception page left enabled regardless of
// environment, controlled by a flag that defaults to true — verbose stack
// traces and internal paths are exposed to any client.
bool debugAlwaysOn = builder.Configuration.GetValue<bool?>("App:Debug") ?? true;
if (debugAlwaysOn)
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler("/Home/Error");
}

// VULN (CWE-693): no HSTS, no security-header middleware configured at all
// (no CSP, X-Frame-Options, X-Content-Type-Options).

app.UseStaticFiles();
app.UseRouting();

app.UseCors(); // applies the wildcard+credentials policy above

app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

// VULN (CWE-548): unauthenticated static serving of the uploads directory,
// enabling directory browsing of uploaded claim documents.
app.UseStaticFiles(new Microsoft.AspNetCore.Builder.StaticFileOptions
{
    FileProvider = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(
        Path.Combine(builder.Environment.ContentRootPath, "uploads")),
    RequestPath = "/files"
});

app.Run();
