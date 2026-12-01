using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Umbraco.Cms.Web.BackOffice.Controllers;
using Umbraco.Cms.Web.Common.Models;

namespace UmbracoTestApp {

    class Program
    {
        static async Task Main(string[] args)
        {
            Console.WriteLine("Umbraco test app - reachability test");
            try { GetAuthControllerDirect(); } catch (Exception) { }
            try { await CallPostLogin(); } catch (Exception) { }
            try { CallGetPasswordConfig(); } catch (Exception) { }
        }

        // CVE-2025-46736
        static async Task CallPostLogin()
        {
            AuthenticationController controller = GetAuthController();
            var model = new LoginModel { Username = "admin", Password = "admin" };
            ActionResult<Umbraco.Cms.Core.Models.ContentEditing.UserDetail> result =
                await controller.PostLogin(model);
        }

        // CVE-2025-49147
        static void CallGetPasswordConfig()
        {
            AuthenticationController controller = GetAuthController();
            var config = controller.GetPasswordConfig(0);
        }

        static AuthenticationController GetAuthController()
        {
            return (AuthenticationController)Activator.CreateInstance(
                typeof(AuthenticationController), true)!;
        }

        // Alternative to GetAuthController(): a direct `new` emits a `newobj` instruction, which lets
        // RTA-based call graph algorithms (e.g. RTA_PLUS) see the controller as instantiated.
        // All dependencies are null, as in the reflection variant (no DI).
        static AuthenticationController GetAuthControllerDirect()
        {
            return new AuthenticationController(
                null!, null!, null!, null!, null!,
                null!, null!, null!, null!, null!,
                null!, null!, null!, null!, null!,
                null!, null!, null!, null!, null!);
        }
    }
}