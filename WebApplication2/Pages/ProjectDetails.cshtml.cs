using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using WebApplication2.Data;
using WebApplication2.Models;
using WebApplication2.Services;

namespace WebApplication2.Pages;

[Authorize]
public class ProjectDetailsModel : PageModel
{
    private readonly ApplicationDbContext _db;
    private readonly EncryptionService _crypto;
    private static readonly string[] AllowedEnvs = { "development", "test", "production" };

    public ProjectDetailsModel(ApplicationDbContext db, EncryptionService crypto)
    {
        _db = db;
        _crypto = crypto;
    }

    public Project Project { get; set; } = null!;
    public List<SecretMetadataDto> Secrets { get; set; } = new();
    public int CurrentPage { get; set; } = 1;
    public int TotalPages { get; set; } = 1;

    [TempData] public string? ErrorMessage { get; set; }
    [TempData] public string? SuccessMessage { get; set; }

    [BindProperty(SupportsGet = true)] public string? Search { get; set; }
    [BindProperty(SupportsGet = true)] public SecretType? FilterType { get; set; }
    [BindProperty(SupportsGet = true)] public string? FilterEnv { get; set; }

    [BindProperty] public string SecretName { get; set; } = string.Empty;
    [BindProperty] public SecretType SecretType { get; set; }
    [BindProperty] public string Environment { get; set; } = "production";
    [BindProperty] public string? SecretDescription { get; set; }
    [BindProperty] public string SecretValue { get; set; } = string.Empty;

    private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    public class SecretMetadataDto
    {
        public int Id { get; set; }
        public string Name { get; set; } = string.Empty;
        public SecretType Type { get; set; }
        public string Environment { get; set; } = string.Empty;
        public string? Description { get; set; }
        public DateTime UpdatedAt { get; set; }
    }

    public async Task<IActionResult> OnGetAsync(int id, int p = 1)
    {
        var project = await _db.Projects.FirstOrDefaultAsync(x => x.Id == id && x.OwnerId == UserId);
        if (project == null)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, Action = "Project.View (Access Denied)", IsSuccess = false });
            await _db.SaveChangesAsync();
            return NotFound();
        }

        Project = project;
        var query = _db.Secrets.Where(s => s.ProjectId == id);

        if (!string.IsNullOrWhiteSpace(Search))
            query = query.Where(s => s.Name.Contains(Search.Trim()));
        if (FilterType.HasValue)
            query = query.Where(s => s.Type == FilterType.Value);
        if (!string.IsNullOrWhiteSpace(FilterEnv) && AllowedEnvs.Contains(FilterEnv))
            query = query.Where(s => s.Environment == FilterEnv);

        const int pageSize = 5;
        var totalCount = await query.CountAsync();
        TotalPages = Math.Max(1, (int)Math.Ceiling(totalCount / (double)pageSize));
        CurrentPage = Math.Clamp(p, 1, TotalPages);

        // Выбираем ТОЛЬКО метаданные, зашифрованные байты даже не достаем из БД (п. 5.2 ТЗ)
        Secrets = await query
            .OrderByDescending(s => s.UpdatedAt)
            .Skip((CurrentPage - 1) * pageSize)
            .Take(pageSize)
            .Select(s => new SecretMetadataDto
            {
                Id = s.Id,
                Name = s.Name,
                Type = s.Type,
                Environment = s.Environment,
                Description = s.Description,
                UpdatedAt = s.UpdatedAt
            })
            .ToListAsync();

        return Page();
    }

    // Отдельный запрос на расшифровку (п. 5.2, 6, 7 ТЗ)
    public async Task<IActionResult> OnPostRevealAsync(int id, int secretId)
    {
        Response.Headers["Cache-Control"] = "no-store, no-cache, must-revalidate";
        Response.Headers["Pragma"] = "no-cache";

        var secret = await _db.Secrets.Include(s => s.Project)
            .FirstOrDefaultAsync(s => s.Id == secretId && s.ProjectId == id && s.Project!.OwnerId == UserId);

        if (secret == null)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secretId, Action = "Secret.Decrypt (Access Denied)", IsSuccess = false });
            await _db.SaveChangesAsync();
            return NotFound(new { error = "Секрет не найден или доступ запрещен." });
        }

        try
        {
            var plainText = _crypto.Decrypt(secret.EncryptedValue, secret.Nonce, secret.AuthTag);
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secret.Id, Action = $"Secret.Decrypt ({secret.Name})", IsSuccess = true });
            await _db.SaveChangesAsync();
            return new JsonResult(new { value = plainText });
        }
        catch (CryptographicException)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secret.Id, Action = $"Secret.DecryptFailed ({secret.Name})", IsSuccess = false });
            await _db.SaveChangesAsync();
            return BadRequest(new { error = "Ошибка расшифрования: данные повреждены или неверный ключ." });
        }
    }

    public async Task<IActionResult> OnPostAddSecretAsync(int id)
    {
        var project = await _db.Projects.FirstOrDefaultAsync(p => p.Id == id && p.OwnerId == UserId);
        if (project == null) return NotFound();

        var name = SecretName?.Trim() ?? "";
        var desc = SecretDescription?.Trim();
        var env = Environment?.Trim().ToLowerInvariant() ?? "";

        if (name.Length < 1 || name.Length > 100 || (desc?.Length ?? 0) > 100)
        {
            ErrorMessage = "Имя секрета должно быть от 1 до 100 символов, описание — до 100.";
            return RedirectToPage(new { id });
        }
        if (!AllowedEnvs.Contains(env) || !Enum.IsDefined(typeof(SecretType), SecretType))
        {
            ErrorMessage = "Недопустимый тип или окружение секрета.";
            return RedirectToPage(new { id });
        }
        if (string.IsNullOrWhiteSpace(SecretValue) || Encoding.UTF8.GetByteCount(SecretValue) > 32768)
        {
            ErrorMessage = "Значение секрета обязательно, не может состоять из одних пробелов и не должно превышать 32 КБ.";
            return RedirectToPage(new { id });
        }

        var normName = name.ToUpperInvariant();
        if (await _db.Secrets.AnyAsync(s => s.ProjectId == id && s.Environment == env && s.NormalizedName == normName))
        {
            ErrorMessage = $"Секрет с именем «{name}» уже существует в окружении {env}.";
            return RedirectToPage(new { id });
        }

        // Сохраняем SecretValue БЕЗ Trim(), чтобы не потерять пробелы и переносы строк (п. 7 ТЗ)
        var (cipher, nonce, tag) = _crypto.Encrypt(SecretValue);
        var secret = new SecretItem
        {
            ProjectId = id,
            Name = name,
            NormalizedName = normName,
            Type = SecretType,
            Environment = env,
            Description = desc,
            EncryptedValue = cipher,
            Nonce = nonce,
            AuthTag = tag
        };

        project.UpdatedAt = DateTime.UtcNow;
        _db.Secrets.Add(secret);
        await _db.SaveChangesAsync();

        _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secret.Id, Action = $"Secret.Create ({secret.Name} [{env}])", IsSuccess = true });
        await _db.SaveChangesAsync();

        SuccessMessage = "Секрет успешно зашифрован и добавлен.";
        return RedirectToPage(new { id });
    }

    public async Task<IActionResult> OnPostEditSecretAsync(int id, int secretId, string editName, SecretType editType, string editEnv, string? editDesc, string? newValue)
    {
        var secret = await _db.Secrets.Include(s => s.Project)
            .FirstOrDefaultAsync(s => s.Id == secretId && s.ProjectId == id && s.Project!.OwnerId == UserId);
        if (secret == null)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secretId, Action = "Secret.Edit (Access Denied)", IsSuccess = false });
            await _db.SaveChangesAsync();
            return NotFound();
        }

        var name = editName?.Trim() ?? "";
        var desc = editDesc?.Trim();
        var env = editEnv?.Trim().ToLowerInvariant() ?? "";

        if (name.Length < 1 || name.Length > 100 || (desc?.Length ?? 0) > 100 || !AllowedEnvs.Contains(env) || !Enum.IsDefined(typeof(SecretType), editType))
        {
            ErrorMessage = "Ошибка валидации при изменении метаданных секрета.";
            return RedirectToPage(new { id });
        }

        var normName = name.ToUpperInvariant();
        if (await _db.Secrets.AnyAsync(s => s.ProjectId == id && s.Id != secretId && s.Environment == env && s.NormalizedName == normName))
        {
            ErrorMessage = $"Секрет с именем «{name}» уже существует в окружении {env}.";
            return RedirectToPage(new { id });
        }

        // Проверка нового значения (п. 5.2 ТЗ: если не передано — оставить прежнее; если одни пробелы — отклонить)
        if (newValue != null)
        {
            if (string.IsNullOrWhiteSpace(newValue) || Encoding.UTF8.GetByteCount(newValue) > 32768)
            {
                ErrorMessage = "Новое значение не может состоять только из пробелов или превышать 32 КБ.";
                return RedirectToPage(new { id });
            }
            var (cipher, nonce, tag) = _crypto.Encrypt(newValue);
            secret.EncryptedValue = cipher;
            secret.Nonce = nonce;
            secret.AuthTag = tag;
        }

        secret.Name = name;
        secret.NormalizedName = normName;
        secret.Type = editType;
        secret.Environment = env;
        secret.Description = desc;
        secret.UpdatedAt = DateTime.UtcNow;
        secret.Project!.UpdatedAt = DateTime.UtcNow;
        _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secretId, Action = $"Secret.Update ({secret.Name})", IsSuccess = true });
        await _db.SaveChangesAsync();
        SuccessMessage = "Секрет обновлен.";
        return RedirectToPage(new { id });
    }
    public async Task<IActionResult> OnPostDeleteSecretAsync(int id, int secretId)

    {
        var secret = await _db.Secrets.Include(s => s.Project)
        .FirstOrDefaultAsync(s => s.Id == secretId && s.ProjectId == id && s.Project!.OwnerId == UserId);
        if (secret == null)
        {
            _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secretId, Action = "Secret.Delete (Access Denied)", IsSuccess = false });
            await _db.SaveChangesAsync();
            return NotFound();
        }
        _db.Secrets.Remove(secret);
        _db.AuditLogs.Add(new AuditLog { UserId = UserId, ProjectId = id, SecretId = secretId, Action = $"Secret.Delete ({secret.Name})", IsSuccess = true });
        await _db.SaveChangesAsync();
        SuccessMessage = "Секрет удален.";
        return RedirectToPage(new { id });
    }
}