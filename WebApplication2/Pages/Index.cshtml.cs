using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using WebApplication2.Data;
using WebApplication2.Models;

namespace WebApplication2.Pages;

[Authorize]
public class IndexModel : PageModel
{
    private readonly ApplicationDbContext _db;
    public IndexModel(ApplicationDbContext db) => _db = db;

    public List<ProjectViewModel> Projects { get; set; } = new();
    public int CurrentPage { get; set; } = 1;
    public int TotalPages { get; set; } = 1;

    [TempData] public string? ErrorMessage { get; set; }
    [TempData] public string? SuccessMessage { get; set; }

    [BindProperty] public string Name { get; set; } = string.Empty;
    [BindProperty] public string? Description { get; set; }

    private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;
    public bool IsAdmin => User.IsInRole("Admin");

    public class ProjectViewModel
    {
        public int Id { get; set; }
        public string Name { get; set; } = string.Empty;
        public string? Description { get; set; }
        public string OwnerEmail { get; set; } = string.Empty;
        public DateTime UpdatedAt { get; set; }
        public int SecretsCount { get; set; }
    }

    public async Task OnGetAsync(int p = 1)
    {
        var query = _db.Projects.Include(x => x.Owner).AsQueryable();
        if (!IsAdmin)
            query = query.Where(x => x.OwnerId == UserId);

        const int pageSize = 5; // По 5 проектов на страницу
        var totalCount = await query.CountAsync();
        TotalPages = Math.Max(1, (int)Math.Ceiling(totalCount / (double)pageSize));
        CurrentPage = Math.Clamp(p, 1, TotalPages);

        Projects = await query
            .OrderByDescending(x => x.UpdatedAt)
            .Skip((CurrentPage - 1) * pageSize)
            .Take(pageSize)
            .Select(x => new ProjectViewModel
            {
                Id = x.Id,
                Name = x.Name,
                Description = x.Description,
                OwnerEmail = x.Owner != null ? x.Owner.Email! : "Неизвестен",
                UpdatedAt = x.UpdatedAt,
                SecretsCount = x.Secrets.Count
            })
            .ToListAsync();
    }

    public async Task<IActionResult> OnPostCreateAsync()
    {
        var trimmedName = Name?.Trim() ?? "";
        var trimmedDesc = Description?.Trim();

        if (trimmedName.Length < 1 || trimmedName.Length > 100 || (trimmedDesc?.Length ?? 0) > 1000)
        {
            ErrorMessage = "Название проекта обязательно (1–100 символов), описание — до 1000 символов.";
            return RedirectToPage();
        }

        var project = new Project { OwnerId = UserId, Name = trimmedName, Description = trimmedDesc };
        _db.Projects.Add(project);
        await _db.SaveChangesAsync();

        _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = project.Id, Action = $"Project.Create ({project.Name})", IsSuccess = true });
        await _db.SaveChangesAsync();

        SuccessMessage = "Проект создан.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostEditAsync(int id, string editName, string? editDescription)
    {
        var project = await _db.Projects.FirstOrDefaultAsync(p => p.Id == id && p.OwnerId == UserId);
        if (project == null)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, Action = "Project.Edit (Access Denied)", IsSuccess = false });
            await _db.SaveChangesAsync();
            return NotFound();
        }

        var trimmedName = editName?.Trim() ?? "";
        var trimmedDesc = editDescription?.Trim();
        if (trimmedName.Length < 1 || trimmedName.Length > 100 || (trimmedDesc?.Length ?? 0) > 1000)
        {
            ErrorMessage = "Некорректная длина названия или описания проекта.";
            return RedirectToPage();
        }

        project.Name = trimmedName;
        project.Description = trimmedDesc;
        project.UpdatedAt = DateTime.UtcNow;

        _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, Action = $"Project.Update ({project.Name})", IsSuccess = true });
        await _db.SaveChangesAsync();

        SuccessMessage = "Проект обновлен.";
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostDeleteAsync(int id)
    {
        var project = await _db.Projects.Include(p => p.Secrets)
            .FirstOrDefaultAsync(p => p.Id == id && (p.OwnerId == UserId || IsAdmin));
        if (project == null)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, Action = "Project.Delete (Access Denied)", IsSuccess = false });
            await _db.SaveChangesAsync();
            return NotFound();
        }

        var count = project.Secrets.Count;
        _db.Projects.Remove(project);
        _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, Action = $"Project.Delete ({project.Name}, удалено секретов: {count})", IsSuccess = true });
        await _db.SaveChangesAsync();

        SuccessMessage = $"Проект удален вместе с секретами ({count} шт.).";
        return RedirectToPage();
    }
}
