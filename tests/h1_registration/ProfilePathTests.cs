using System;
using Berga.H1;
public static class ProfilePathTests {
 public static int Main() {
  int tests=0;
  string sid="S-1-5-21-111-222-333-1007";
  string result=NativeService.ProfileRegistryPath(sid);
  string[] segments=result.Split('\\');
  if(segments.Length!=6 || segments[4]!="ProfileList" || segments[5]!=sid)throw new Exception("profile_hierarchy");tests++;
  if(result.Contains("ProfileListS-"))throw new Exception("historical_missing_separator");tests++;
  foreach(string bad in new string[]{null,"",sid+"\\Other",sid+"\n","S-1-5-18","S-1-5-21-1-2-3"}) {
   bool rejected=false;
   try {NativeService.ProfileRegistryPath(bad);} catch(ArgumentException){rejected=true;}
   if(!rejected)throw new Exception("invalid_sid_accepted");tests++;
  }
  Console.WriteLine("PASS "+tests+" profile-path controls; no registry, SCM, logon or CNG API called");
  return 0;
 }
}
