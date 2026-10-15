using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

class SentinelSetup {
 const string PayloadHash="@@HASH@@";
 static string Quote(string value) {
  var b=new StringBuilder("\"");int slash=0;
  foreach(char c in value) {
   if(c=='\\'){slash++;continue;}
   if(c=='"'){b.Append('\\',slash*2+1);b.Append('"');}
   else {b.Append('\\',slash);b.Append(c);}
   slash=0;
  }
  b.Append('\\',slash*2);b.Append('"');return b.ToString();
 }
 [STAThread] static int Main(string[] args) {
  string temp=null;
  try {
   // Fail before extraction; never install framework/PowerShell or relax policy.
   if(!Environment.Is64BitOperatingSystem || IntPtr.Size!=8)throw new Exception("Windows x64 required");
   using(var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full")) {
    if(key==null || Convert.ToInt32(key.GetValue("Release",0))<393295)throw new Exception("NET46 required");
   }
   using(var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine")) {
    Version ps; if(key==null || !Version.TryParse(Convert.ToString(key.GetValue("PowerShellVersion","")),out ps) || ps<new Version(5,1))throw new Exception("PowerShell51 required");
   }
   if(!File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),@"WindowsPowerShell\v1.0\powershell.exe")))throw new Exception("PowerShell x64 missing");
   if(args.Length==0){
    Application.EnableVisualStyles();
    MessageBox.Show("Berga Sentinel Agent\nCandidata de laboratório 0.2.0rc1\nInstalação privada; não provisiona certificados nem cadastra o endpoint.\nSelecione destino e configuração aprovada. Identidade existente será preservada.","Berga CyberSec",MessageBoxButtons.OK,MessageBoxIcon.Information);
    var folder=new FolderBrowserDialog();folder.Description="Destino exclusivo do Berga Sentinel";folder.SelectedPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"BergaCyberSec");
    if(folder.ShowDialog()!=DialogResult.OK)return 2;
    var config=new OpenFileDialog();config.Title="Configuração JSON aprovada (cancelar instala sem configurar)";config.Filter="Configuração|*.json";
    args=config.ShowDialog()==DialogResult.OK?new[]{"install","--target",Path.Combine(folder.SelectedPath,"SentinelAgent"),"--config",config.FileName}:new[]{"install","--target",Path.Combine(folder.SelectedPath,"SentinelAgent")};
   }
   temp=Path.Combine(Path.GetTempPath(),"BergaSetup-"+Guid.NewGuid().ToString("N"));
   if(Directory.Exists(temp))throw new Exception("Temporary collision");
   Directory.CreateDirectory(temp);
   byte[] bytes;
   using(var stream=typeof(SentinelSetup).Assembly.GetManifestResourceStream("payload.zip"))
   using(var memory=new MemoryStream()){stream.CopyTo(memory);bytes=memory.ToArray();}
   using(var sha=SHA256.Create()){
    string hash=BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
    if(hash!=PayloadHash)throw new Exception("Payload integrity");
   }
   using(var zip=new ZipArchive(new MemoryStream(bytes),ZipArchiveMode.Read)){
    long total=0;
    foreach(var entry in zip.Entries){
     total+=entry.Length;if(total>512L*1024*1024)throw new Exception("Payload budget");
     string output=Path.GetFullPath(Path.Combine(temp,entry.FullName.Replace('/',Path.DirectorySeparatorChar)));
     if(!output.StartsWith(temp+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new Exception("Unsafe member");
     if(entry.FullName.EndsWith("/")){Directory.CreateDirectory(output);continue;}
     Directory.CreateDirectory(Path.GetDirectoryName(output));
     using(var input=entry.Open())using(var dest=new FileStream(output,FileMode.CreateNew))input.CopyTo(dest);
    }
   }
   var cmd=new StringBuilder("-I -B "+Quote(Path.Combine(temp,"install.py")));
   foreach(var arg in args)cmd.Append(" "+Quote(arg));
   var info=new ProcessStartInfo(Path.Combine(temp,"runtime","python.exe"),cmd.ToString());
   info.UseShellExecute=false;info.CreateNoWindow=true;info.WorkingDirectory=temp;info.RedirectStandardOutput=true;info.RedirectStandardError=true;
   var process=Process.Start(info);var stdoutTask=process.StandardOutput.ReadToEndAsync();var stderrTask=process.StandardError.ReadToEndAsync();process.WaitForExit();Console.Write(stdoutTask.Result);if(process.ExitCode!=0)Console.Error.WriteLine("Installation/configuration validation failed.");return process.ExitCode;
  } catch(Exception){Console.Error.WriteLine("Berga installer failed safely; review prerequisites and integrity.");return 1;}
  finally {
   if(temp!=null && Path.GetFullPath(temp).StartsWith(Path.GetFullPath(Path.GetTempPath()),StringComparison.OrdinalIgnoreCase) && Path.GetFileName(temp).StartsWith("BergaSetup-"))
    try{Directory.Delete(temp,true);}catch{}
  }
 }
}

