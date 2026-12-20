using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using WebApplication2.Models;

namespace WebApplication2.Pages;

public class LogoutModel : PageModel
{
    private readonly SignInManager<AppUser> _signInManager;
    public LogoutModel(SignInManager<AppUser> signInManager) => _signInManager = signInManager;

    public async Task<IActionResult> OnGetAsync()
    {
        await _signInManager.SignOutAsync();
        return RedirectToPage("/Index"); // Автоматически перекинет на форму входа
    }
}
