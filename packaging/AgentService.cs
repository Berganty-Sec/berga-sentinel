using System;
using System.IO;
using System.Diagnostics;
using System.ServiceProcess;
using System.Web.Script.Serialization;
using System.Collections.Generic;
using System.Threading;

class AgentService:ServiceBase {
 Process child;string root,stop;Timer monitor;readonly object gate=new object();bool stopping;
 public AgentService(string path){root=Path.GetFullPath(path);ServiceName="BergaSentinelAgent";CanStop=true;CanShutdown=true;AutoLog=false;}
 static string Q(string s){return "\""+s.Replace("\"","\\\"")+"\"";}
 void Launch(bool check){
  var current=new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(File.ReadAllText(Path.Combine(root,"current.json")));
  string id=(string)current["release"];
  if(Path.GetFileName(id)!=id||id.Contains(".."))throw new Exception("Unsafe release");
  string release=Path.Combine(root,"releases",id);
  stop=Path.Combine(root,"state","control","service.stop");
  if(!check&&File.Exists(stop))File.Delete(stop);
  string args="-I -B -m berga_sentinel.agent.runner --config "+Q(Path.Combine(root,"state","agent.json"))+
   (check?" --check-config":" --stop-file "+Q(stop));
  var start=new ProcessStartInfo(Path.Combine(release,"runtime","python.exe"),args);
  start.UseShellExecute=false;start.CreateNoWindow=true;start.WorkingDirectory=release;
  child=Process.Start(start);
 }
 protected override void OnStart(string[] args){
  Launch(false);
  monitor=new Timer(delegate(object ignored){
   bool ended;lock(gate){ended=!stopping&&child!=null&&child.HasExited;}
   if(ended){ExitCode=1;Stop();}
  },null,1000,1000);
 }
 protected override void OnShutdown(){OnStop();}
 protected override void OnStop(){
  lock(gate){
   if(stopping)return;stopping=true;
   if(monitor!=null){monitor.Dispose();monitor=null;}
   if(child==null)return;
   if(!child.HasExited){File.WriteAllText(stop,"stop");if(!child.WaitForExit(60000)){child.Kill();child.WaitForExit();}}
   child.Dispose();child=null;
  }
 }
 static int Main(string[] args){
  try{
   int i=Array.IndexOf(args,"--root");if(i<0||i+1>=args.Length)return 2;
   var service=new AgentService(args[i+1]);
   if(Array.IndexOf(args,"--check")>=0){service.Launch(true);service.child.WaitForExit();return service.child.ExitCode;}
   ServiceBase.Run(service);return 0;
  }catch{Console.Error.WriteLine("Agent service unavailable; configuration/enrollment required.");return 1;}
 }
}

