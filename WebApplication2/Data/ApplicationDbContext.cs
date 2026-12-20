using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using WebApplication2.Models;

namespace WebApplication2.Data;

public class ApplicationDbContext : IdentityDbContext<AppUser, AppRole, string>
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options) { }

    public DbSet<Project> Projects => Set<Project>();
    public DbSet<SecretItem> Secrets => Set<SecretItem>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        // Уникальность имени секрета в пределах пары «проект + окружение» без учета регистра (п. 7 ТЗ)
        builder.Entity<SecretItem>()
            .HasIndex(s => new { s.ProjectId, s.Environment, s.NormalizedName })
            .IsUnique();

        // Удаление секретов одной транзакцией при удалении проекта (п. 5.1 ТЗ)
        builder.Entity<Project>()
            .HasMany(p => p.Secrets)
            .WithOne(s => s.Project)
            .HasForeignKey(s => s.ProjectId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}
