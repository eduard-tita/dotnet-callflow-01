using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Umbraco.Cms.Web.BackOffice.Controllers;
using Umbraco.Cms.Web.Common.Models;
using Cake.Compression.Classes;
using Cake.Core.IO;

namespace UmbracoTestApp {

    class Program
    {
        static async Task Main(string[] args)
        {
            Console.WriteLine("Umbraco test app - reachability test");
            try { GetAuthControllerDirect(); } catch (Exception) { }
            try { await CallPostLogin(); } catch (Exception) { }
            try { CallGetPasswordConfig(); } catch (Exception) { }
            try { CallCakeGZipUncompress(); } catch (Exception) { }
            try { CallSquirrelFullInstall(); } catch (Exception) { }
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

        // Longer chain via a component that wraps the vulnerable one (SharpZipLib 1.2.0, CVE-2021-32840 tar path traversal):
        // Program -> Cake.Compression.Classes.GZip.Uncompress -> ICSharpCode.SharpZipLib.Tar.TarArchive.ExtractContents
        // The app never references SharpZipLib directly.
        static void CallCakeGZipUncompress()
        {
            new GZip(null!, null!, null!).Uncompress(new FilePath("archive.tar.gz"), new DirectoryPath("out"));
        }

        // Longer chain via a component that wraps the vulnerable one (SharpCompress 0.17.1, zip-slip path traversal):
        // Program -> Squirrel.UpdateManager.FullInstall -> (internal install code) -> Squirrel.Utility.ExtractZipToDirectory
        //   -> SharpCompress extraction (WriteToDirectory)
        // The app never references SharpCompress directly.
        static void CallSquirrelFullInstall()
        {
            using var manager = new Squirrel.UpdateManager("https://example.invalid/releases");
            manager.FullInstall();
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