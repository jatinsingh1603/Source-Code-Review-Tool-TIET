using System.Collections.Generic;

public class RegisterBook<TEntry> where TEntry : class
{
    private readonly List<TEntry> registeredEntries = new List<TEntry>();

    public void Register(TEntry newcomer) => registeredEntries.Add(newcomer);

    public int Count => registeredEntries.Count;
}
