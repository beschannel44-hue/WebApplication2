using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using WebApplication2.Data;
using WebApplication2.Models;

namespace WebApplication2.Pages;

[Authorize]
public class AuditModel : PageModel
{
    private readonly ApplicationDbContext _db;
    public AuditModel(ApplicationDbContext db) => _db = db;

    public List<AuditLog> Logs { get; set; } = new();
    public int CurrentPage { get; set; } = 1;
    public int TotalPages { get; set; } = 1;

    [BindProperty(SupportsGet = true)] public string? SearchAction { get; set; }
    [BindProperty(SupportsGet = true)] public string? Category { get; set; } // "Project" или "Secret"
    [BindProperty(SupportsGet = true)] public string? Status { get; set; }   // "success" или "error"
    [BindProperty(SupportsGet = true)] public DateTime? FilterDate { get; set; }

    public async Task OnGetAsync(int p = 1)
    {
        var userId = User.FindFirstValue(ClaimTypes.NameIdentifier)!;
        var query = _db.AuditLogs.AsQueryable();

        if (!User.IsInRole("Admin"))
            query = query.Where(l => l.UserId == userId);

        if (!string.IsNullOrWhiteSpace(SearchAction))
            query = query.Where(l => l.Action.Contains(SearchAction.Trim()));

        if (Category == "Project")
            query = query.Where(l => l.Action.StartsWith("Project."));
        else if (Category == "Secret")
            query = query.Where(l => l.Action.StartsWith("Secret."));

        if (Status == "success")
            query = query.Where(l => l.IsSuccess);
        else if (Status == "error")
            query = query.Where(l => !l.IsSuccess);

        if (FilterDate.HasValue)
        {
            var startUtc = DateTime.SpecifyKind(FilterDate.Value.Date, DateTimeKind.Local).ToUniversalTime();
            var endUtc = startUtc.AddDays(1);
            query = query.Where(l => l.Timestamp >= startUtc && l.Timestamp < endUtc);
        }

        const int pageSize = 10; // По 10 записей на страницу
        var totalCount = await query.CountAsync();
        TotalPages = Math.Max(1, (int)Math.Ceiling(totalCount / (double)pageSize));
        CurrentPage = Math.Clamp(p, 1, TotalPages);

        Logs = await query
            .OrderByDescending(l => l.Timestamp)
            .Skip((CurrentPage - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync();
    }
}
