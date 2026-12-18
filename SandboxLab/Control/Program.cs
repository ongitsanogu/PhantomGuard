// SPDX-License-Identifier: GPL-3.0-only
if(Environment.UserName!="WDAGUtilityAccount"||!Directory.Exists(@"C:\PGInput")||
    !string.Equals(Path.GetDirectoryName(Environment.ProcessPath),Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),"Downloads"),StringComparison.OrdinalIgnoreCase)||
    args is not ["control",string port]||!int.TryParse(port,out int number))return 98;
return await LabWorkload.Workload("control",number);
