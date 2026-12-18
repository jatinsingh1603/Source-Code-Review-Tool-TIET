using System.Diagnostics;

namespace Vault;

public class Export
{
    public void Run(string name)
    {
        Process.Start("tar", "czf archive.tgz " + name);
    }
}
