using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;

namespace WebApplication2.Models;

public class AppUser : IdentityUser { }

public enum SecretType { Password, ApiKey, Token, ConnectionString, CustomText }

public class Project
{
    public int Id { get; set; }
    public string OwnerId { get; set; } = string.Empty;
    public AppUser? Owner { get; set; }

    [Required, MaxLength(100)]
    public string Name { get; set; } = string.Empty;

    [MaxLength(1000)]
    public string? Description { get; set; }

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;

    public List<SecretItem> Secrets { get; set; } = new();
}
public class AppRole : IdentityRole { }

public class SecretItem
{
    public int Id { get; set; }
    public int ProjectId { get; set; }
    public Project? Project { get; set; }

    [Required, MaxLength(100)]
    public string Name { get; set; } = string.Empty;

    [Required, MaxLength(100)]
    public string NormalizedName { get; set; } = string.Empty; // Для уникальности без учета регистра

    public SecretType Type { get; set; }

    [Required, MaxLength(20)]
    public string Environment { get; set; } = "production"; // development, test, production

    [MaxLength(100)]
    public string? Description { get; set; }

    public byte[] EncryptedValue { get; set; } = Array.Empty<byte>();
    public byte[] Nonce { get; set; } = Array.Empty<byte>();
    public byte[] AuthTag { get; set; } = Array.Empty<byte>();

    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

public class AuditLog
{
    public int Id { get; set; }
    public string UserId { get; set; } = string.Empty;
    public int? ProjectId { get; set; }
    public int? SecretId { get; set; }
    public string Action { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public bool IsSuccess { get; set; }
}
