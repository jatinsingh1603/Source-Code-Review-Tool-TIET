using System.Security.Cryptography;

class A
{
    object M()
    {
        // ruleid: csharp.crypto.weak-algorithm
        return MD5.Create();
    }
}

class C
{
    object M()
    {
        // ok: csharp.crypto.weak-algorithm
        return SHA256.Create();
    }
}

class Case2
{
    object M(byte[] data)
    {
        // ruleid: csharp.crypto.weak-algorithm
        return System.Security.Cryptography.MD5.HashData(data);
    }
}

class Case3
{
    object M()
    {
        // ruleid: csharp.crypto.weak-algorithm
        return HashAlgorithm.Create("MD5");
    }
}

class Case4
{
    object M(byte[] data)
    {
        // ok: csharp.crypto.weak-algorithm
        return SHA256.HashData(data);
    }
}
