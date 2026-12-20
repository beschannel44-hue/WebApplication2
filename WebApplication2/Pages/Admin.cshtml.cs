using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.EntityFrameworkCore;
using WebApplication2.Models;

namespace WebApplication2.Pages;

[Authorize(Roles = "Admin")]
public class AdminModel : PageModel
{
    private readonly UserManager<AppUser> _userManager;
    public AdminModel(UserManager<AppUser> userManager) => _userManager = userManager;

    public List<UserRow> Users { get; set; } = new();
    [TempData] public string? Message { get; set; }

    public class UserRow
    {
        public string Id { get; set; } = string.Empty;
        public string Email { get; set; } = string.Empty;
        public string Roles { get; set; } = string.Empty;
        public bool IsLockedOut { get; set; }
    }

    public async Task OnGetAsync()
    {
        var allUsers = await _userManager.Users.ToListAsync();
        foreach (var u in allUsers)
        {
            var roles = await _userManager.GetRolesAsync(u);
            Users.Add(new UserRow
            {
                Id = u.Id,
                Email = u.Email ?? u.UserName ?? "",
                Roles = string.Join(", ", roles),
                IsLockedOut = await _userManager.IsLockedOutAsync(u)
            });
        }
    }

    public async Task<IActionResult> OnPostCreateUserAsync(string newEmail, string newPassword, string role)
    {
        if (string.IsNullOrWhiteSpace(newEmail) || string.IsNullOrWhiteSpace(newPassword))
            return RedirectToPage();

        var user = new AppUser { UserName = newEmail.Trim(), Email = newEmail.Trim(), EmailConfirmed = true };
        var res = await _userManager.CreateAsync(user, newPassword);
        if (res.Succeeded)
        {
            await _userManager.AddToRoleAsync(user, role == "Admin" ? "Admin" : "User");
            Message = $"Пользователь {user.Email} создан с ролью {role}.";
        }
        else
        {
            Message = "Ошибка: " + string.Join("; ", res.Errors.Select(e => e.Description));
        }
        return RedirectToPage();
    }

    public async Task<IActionResult> OnPostUnlockAsync(string id)
    {
        var user = await _userManager.FindByIdAsync(id);
        if (user != null)
        {
            await _userManager.SetLockoutEndDateAsync(user, null);
            await _userManager.ResetAccessFailedCountAsync(user);
            Message = $"Блокировка снята с {user.Email}.";
        }
        return RedirectToPage();
    }
}
