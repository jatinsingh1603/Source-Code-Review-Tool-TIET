using System.Diagnostics;

class A
{
    void M(string host)
    {
        // ruleid: csharp.injection.process-start
        Process.Start("ping " + host);
    }
}

class B
{
    void M(string host)
    {
        // ruleid: csharp.injection.process-start
        Process.Start($"ping {host}");
    }
}

class C
{
    void M()
    {
        // ok: csharp.injection.process-start
        Process.Start("notepad.exe");
    }
}

class Case3
{
    object M(string host)
    {
        // ruleid: csharp.injection.process-start
        return Process.Start("cmd.exe", "/c ping " + host);
    }
}

class Case4
{
    object M(string host)
    {
        // ruleid: csharp.injection.process-start
        return new ProcessStartInfo { FileName = "ping", Arguments = "-c1 " + host };
    }
}

class Case5
{
    object M(string host)
    {
        // ok: csharp.injection.process-start
        return Process.Start("ping", "-c1 127.0.0.1");
    }
}
