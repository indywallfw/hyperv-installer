// What the window and the PowerShell scripts exchange. The scripts do all
// the work on Hyper-V; they are in this EXE as resources and are written to
// Program Files, where only administrators can change them (they run
// elevated). Both sides exchange files, so nothing typed in the window ends
// up on a command line.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace Indywall.Setup
{
    public class AdapterInfo
    {
        public string Name { get; set; }
        public string Description { get; set; }
        public bool Up { get; set; }
        /// <summary>the external switch that uses it already, empty when none does</summary>
        public string Switch { get; set; }
        /// <summary>carries this computer's internet connection</summary>
        public bool Preferred { get; set; }

        public override string ToString()
        {
            return Name + " (" + Description + (Up ? "" : ", not connected") + ")";
        }
    }

    /// <summary>this computer, from Get-IWSetupInfo</summary>
    public class ComputerInfo
    {
        /// <summary>ready, missing or stopped</summary>
        public string HyperV { get; set; }
        public List<AdapterInfo> Adapters { get; set; }
        public List<string> Vms { get; set; }
        public double FreeMemoryGB { get; set; }

        public static ComputerInfo Parse(string json)
        {
            var info = new JavaScriptSerializer().Deserialize<ComputerInfo>(json);
            if (info == null || info.HyperV == null) throw new SetupException("This computer's Hyper-V settings could not be read.");
            info.Adapters = info.Adapters ?? new List<AdapterInfo>();
            info.Vms = info.Vms ?? new List<string>();
            return info;
        }
    }

    /// <summary>the choices in the window</summary>
    public class InstallOptions
    {
        public string VmName = "Indywall";
        /// <summary>empty: Hyper-V's default folder</summary>
        public string VmPath = "";
        public int Cpu = 4;
        /// <summary>0: as much as is free, 8 GB at most</summary>
        public int MemoryGB;
        public int DiskGB = 64;
        public AdapterInfo Adapter;
        public string LanAddress = "10.23.5.1";

        /// <summary>what is wrong with the choices, null when nothing is</summary>
        public string Problem(ComputerInfo computer)
        {
            if (!Regex.IsMatch(VmName, @"\A[A-Za-z0-9]([A-Za-z0-9 _.-]{0,62}[A-Za-z0-9])?\z"))
                return "The VM name can have letters, digits, spaces, dots, dashes and underscores, and starts and ends with a letter or digit.";
            foreach (string vm in computer.Vms)
                if (string.Equals(vm, VmName, StringComparison.OrdinalIgnoreCase))
                    return "There is already a VM named " + vm + ". Choose another name, or remove that VM first.";
            if (Adapter == null) return "Choose the network adapter that connects to the internet.";
            IPAddress lan;
            if (!Regex.IsMatch(LanAddress, @"\A[0-9]{1,3}(\.[0-9]{1,3}){3}\z") || !IPAddress.TryParse(LanAddress, out lan))
                return "The LAN address must be an IPv4 address such as 10.23.5.1.";
            if (VmPath != "" && !Regex.IsMatch(VmPath, @"\A[A-Za-z]:\\"))
                return "The VM folder must be on a drive of this computer.";
            return null;
        }

        /// <summary>the parameters of Install-Indywall.ps1; what is not set keeps its default there</summary>
        public string ToJson(string isoPath, string resultPath)
        {
            var values = new Dictionary<string, object>();
            values["IsoPath"] = isoPath;
            values["ResultPath"] = resultPath;
            values["VmName"] = VmName;
            if (VmPath != "") values["VmPath"] = VmPath;
            values["Cpu"] = Cpu;
            if (MemoryGB > 0) values["MemoryGB"] = MemoryGB;
            values["DiskGB"] = DiskGB;
            values["WanAdapter"] = Adapter.Name;
            // an adapter belongs to one external switch only: use the one it has
            if (!string.IsNullOrEmpty(Adapter.Switch)) values["WanSwitch"] = Adapter.Switch;
            values["LanAddress"] = LanAddress;
            return new JavaScriptSerializer().Serialize(values);
        }
    }

    /// <summary>the folder with the scripts, images and logs</summary>
    public class Workspace
    {
        public readonly string Root;

        public Workspace(string root) { Root = root; }

        public static Workspace Default()
        {
            return new Workspace(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Indywall\Installer"));
        }

        public string Images { get { return Path.Combine(Root, "images"); } }
        public string Logs { get { return Path.Combine(Root, "logs"); } }
        string ResultPath { get { return Path.Combine(Root, "result.txt"); } }

        /// <summary>writes the scripts in this EXE (resources named scripts/...)</summary>
        public void Extract()
        {
            Assembly exe = Assembly.GetExecutingAssembly();
            foreach (string name in exe.GetManifestResourceNames())
            {
                if (!name.StartsWith("scripts/")) continue;
                string path = Path.Combine(Root, name.Substring("scripts/".Length).Replace('/', '\\'));
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                using (Stream from = exe.GetManifestResourceStream(name))
                using (Stream to = File.Create(path)) from.CopyTo(to);
            }
        }

        public static string Resource(string name)
        {
            using (var reader = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream(name), Encoding.UTF8))
                return reader.ReadToEnd();
        }

        /// <summary>runs Start-Setup.ps1 with one of its actions, in a window of its own or hidden</summary>
        public Process Start(string action, bool window)
        {
            var start = new ProcessStartInfo();
            start.FileName = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            start.Arguments = "-NoLogo -NoProfile -ExecutionPolicy Bypass -File \"" + Path.Combine(Root, "Start-Setup.ps1") + "\" -Action " + action;
            start.WorkingDirectory = Root;
            start.UseShellExecute = false;
            start.CreateNoWindow = !window;
            // PowerShell 7 puts its own module folders here, which Windows PowerShell cannot use
            start.EnvironmentVariables.Remove("PSModulePath");
            return Process.Start(start);
        }

        public ComputerInfo ReadComputer()
        {
            string file = Path.Combine(Root, "computer.json");
            if (File.Exists(file)) File.Delete(file);
            using (Process process = Start("Info", false))
            {
                if (!process.WaitForExit(120000))
                {
                    process.Kill();
                    throw new SetupException("Hyper-V did not answer within two minutes.");
                }
            }
            if (!File.Exists(file)) throw new SetupException("This computer's Hyper-V settings could not be read.");
            return ComputerInfo.Parse(File.ReadAllText(file));
        }

        public Process StartInstall(InstallOptions options, string isoPath)
        {
            if (File.Exists(ResultPath)) File.Delete(ResultPath);
            File.WriteAllText(Path.Combine(Root, "options.json"), options.ToJson(isoPath, ResultPath), new UTF8Encoding(true));
            return Start("Install", true);
        }

        /// <summary>the web GUI's address once the install is done, null until then</summary>
        public string Result()
        {
            try
            {
                if (!File.Exists(ResultPath)) return null;
                string text = File.ReadAllText(ResultPath).Trim();
                // it is opened in the browser: an address, nothing else
                return Regex.IsMatch(text, @"\Ahttps://[0-9]{1,3}(\.[0-9]{1,3}){3}\z") ? text : null;
            }
            catch (IOException) { return null; }   // being written
        }
    }
}
